//! Declarative configuration for the Wrath daemon.
//!
//! Configuration is TOML. Secrets are **never** stored as plaintext literals in
//! the file. Two reference styles are enforced, per field:
//!
//! - Every field in [`SECRET_FIELDS`] — `daemon.root_token`, `vault.passphrase`,
//!   `ha_bridge.token`, `hue.application_key`, `mqtt.password`,
//!   `zigbee.password`,
//!   `federation.edge.bearer_token`, `homekit.setup_code`,
//!   `homekit_controller.setup_code`, `esphome.encryption_key` and
//!   `backup.passphrase` — must be an `${ENV_VAR}` placeholder expanded from the
//!   process environment. The fields in [`VAULT_HANDLE_SECRET_FIELDS`] may instead
//!   hold a `secret://` vault handle, which the hub resolves when it starts that
//!   integration. A literal value is rejected before deserialization.
//! - `${ENV_VAR}` placeholders inside a table whose `enabled = false` are left
//!   alone, so a turned-off section never requires its variables to be set. `presence.webhook_secrets.*` and
//!   `camera.cameras[].password` are tables/arrays, so they are checked by
//!   dedicated passes with the same rule.
//! - The dedicated handle fields `aladdin.secret_handle`,
//!   `notify.channels[].secret_handle`,
//!   `notify.channels[].user_secret_handle`, `shelly.devices[].secret_handle`,
//!   `media.secret_handle`, `calendar.secret_handle`,
//!   `camera.cameras[].secret_handle`, `tplink.devices[].secret_handle`,
//!   `appletv.devices[].secret_handle`, `unifi.secret_handle`,
//!   `tv.televisions[].secret_handle`, `tuya.devices[].secret_handle`,
//!   `frigate.sources[].secret_handle`, `solar.devices[].secret_handle`,
//!   `ev.chargers[].secret_handle`,
//!   `irrigation.controllers[].secret_handle`, `nest.secret_handle`,
//!   `sonoff.devices[].secret_handle`, `meross.devices[].secret_handle`,
//!   `alarm.users[].pin_secret_handle`,
//!   `bambu.printers[].access_code_handle` and
//!   `hvac.controllers[].secret_handle`
//!   must instead be opaque `secret://`
//!   Vault references: the cleartext stays in the sealed Vault and only the
//!   reference is written here.
//!
//! A configuration that hard-codes a token, passphrase or key is rejected.
//!
//! Environment expansion happens on the parsed [`toml::Value`] syntax tree,
//! never on the raw text. Values pulled from the environment therefore cannot
//! inject TOML syntax (quotes, newlines, table headers) or alter unrelated
//! fields, and secret-field checks operate on exact typed paths rather than on
//! text matching.
//!
//! Every section that carries a secret implements a redacting [`fmt::Debug`]
//! so a log line can never reveal a token.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wrath_adapter_flow::FlowSpec;
use wrath_core::is_strictly_local_cidr;

/// Default loopback port the Wrath HTTP API binds to.
pub const DEFAULT_BIND_PORT: u16 = 8787;

/// Default `[homekit] scope`: every device of the home.
pub const DEFAULT_HOMEKIT_SCOPE: &str = "/**";

/// Limit the number of path comparisons per device on each bridge refresh.
pub(crate) const MAX_HOMEKIT_EXCLUSIONS: usize = 128;

/// Default HomeKit accessory-server port used by the bridge scope.
pub const DEFAULT_HOMEKIT_PORT: u16 = 51826;

/// Request a dual-stack listener, falling back to IPv4 on hosts without IPv6.
pub(crate) const DEFAULT_HOMEKIT_IP: std::net::IpAddr =
    std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);

/// Environment placeholders that must never receive a hard-coded default on a
/// secret-bearing field. `${VAR:-literal}` would embed the literal in the file.
const ENV_DEFAULT_SEPARATOR: &str = ":-";

/// Prefix of an opaque Vault reference. The cleartext of the secret lives in
/// the sealed Vault, not in the configuration file.
const SECRET_REFERENCE_PREFIX: &str = "secret://";

/// Typed paths of every secret-bearing configuration field.
const SECRET_FIELDS: &[&[&str]] = &[
    &["daemon", "root_token"],
    &["vault", "passphrase"],
    &["ha_bridge", "token"],
    &["hue", "application_key"],
    &["mqtt", "password"],
    &["zigbee", "password"],
    &["federation", "edge", "bearer_token"],
    &["homekit", "setup_code"],
    &["homekit_controller", "setup_code"],
    &["esphome", "encryption_key"],
    &["backup", "passphrase"],
];

/// Secret fields that also accept a `secret://` vault handle instead of `${ENV_VAR}`.
///
/// `secret://<name>` is looked up in the integration's own vault scope (where guided
/// setup seals it); `secret://adapters/<adapter>/<name>` names the scope explicitly.
const VAULT_HANDLE_SECRET_FIELDS: &[&[&str]] = &[
    &["ha_bridge", "token"],
    &["hue", "application_key"],
    &["mqtt", "password"],
    &["zigbee", "password"],
    &["homekit", "setup_code"],
    &["homekit_controller", "setup_code"],
    &["esphome", "encryption_key"],
];

const REDACTED: &str = "[REDACTED]";

/// The state database's file name inside the data folder.
pub const STATE_DB_FILE: &str = "state.db";

/// The vault's file name inside the data folder.
pub const VAULT_FILE: &str = "vault.bin";

/// The Apple Home pairing file's name inside the data folder.
pub const HOMEKIT_PAIRINGS_FILE: &str = "homekit-pairings.json";

/// The HomeKit accessory pairing file's name inside the data folder.
pub const CONTROLLER_PAIRINGS_FILE: &str = "homekit-controller-pairings.json";

/// The largest configuration file the hub reads. A real one is a few kilobytes; the limit
/// only stops an endless or runaway file from filling the memory.
pub const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// Default maximum bytes per local error log file (2 MiB).
pub const DEFAULT_ERROR_LOG_MAX_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Minimum allowed value for `[error_logs] max_file_bytes` (64 KiB).
pub const MIN_ERROR_LOG_MAX_FILE_BYTES: usize = 64 * 1024;

/// Maximum allowed value for `[error_logs] max_file_bytes` (50 MiB).
pub const MAX_ERROR_LOG_MAX_FILE_BYTES: usize = 50 * 1024 * 1024;

/// Optional local-only error log collection settings (`[error_logs]`).
///
/// Controls redacted `WARN` and `ERROR` collection into `<data_dir>/logs/errors.jsonl`.
/// Nothing is ever transmitted over the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ErrorLogsSection {
    /// Initial default for local error log collection when no persisted
    /// `<data_dir>/logs/settings.json` preference exists yet.
    pub enabled: bool,
    /// Maximum bytes per log file before rotating to `errors.1.jsonl`.
    /// Must be in `65_536..=52_428_800` (64 KiB to 50 MiB).
    pub max_file_bytes: usize,
}

impl Default for ErrorLogsSection {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_bytes: DEFAULT_ERROR_LOG_MAX_FILE_BYTES,
        }
    }
}

/// Which storage files a document names itself; the rest go inside the data folder.
#[derive(Debug, Default)]
struct NamedFiles {
    state_db: bool,
    vault_path: bool,
    homekit_pairings: bool,
    controller_pairings: bool,
    controllers_pairings: Vec<bool>,
}

impl NamedFiles {
    fn read(value: &toml::Value) -> Self {
        let has = |section: &str, key: &str| {
            value
                .get(section)
                .and_then(|table| table.get(key))
                .is_some()
        };
        Self {
            state_db: has("daemon", "state_db"),
            vault_path: has("vault", "path"),
            homekit_pairings: has("homekit", "pairing_store_path"),
            controller_pairings: has("homekit_controller", "pairing_store_path"),
            controllers_pairings: value
                .get("homekit_controllers")
                .and_then(toml::Value::as_array)
                .map(|list| {
                    list.iter()
                        .map(|entry| entry.get("pairing_store_path").is_some())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

/// `true` for a level the hub's log understands: `error`, `warn`, `info`, `debug`, `trace` or
/// `off`, or a comma-separated list of those and `part=level` entries.
pub fn is_log_level(value: &str) -> bool {
    const LEVELS: [&str; 6] = ["error", "warn", "info", "debug", "trace", "off"];
    let level = |text: &str| LEVELS.contains(&text.trim().to_ascii_lowercase().as_str());
    value.split(',').all(|part| match part.split_once('=') {
        Some((target, wanted)) => !target.trim().is_empty() && level(wanted),
        None => level(part),
    })
}

/// The folder a configuration file is in, as an absolute path: relative paths in the file
/// are read from here.
pub fn config_folder(path: &Path) -> PathBuf {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::path::absolute(parent).unwrap_or_else(|_| parent.to_path_buf())
}

/// Reads a configuration file, refusing a folder, an endless file and text that is not
/// UTF-8 with a message that names the file and the fix. A leading byte-order mark is
/// dropped by the parser.
pub fn read_config_file(path: &Path) -> Result<String, ConfigError> {
    use std::io::Read as _;
    let problem = |problem: String, fix: &str| ConfigError::File {
        path: path.to_path_buf(),
        problem,
        fix: fix.to_string(),
    };
    let io = |source: std::io::Error| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    };
    let metadata = std::fs::metadata(path).map_err(io)?;
    if metadata.is_dir() {
        return Err(problem(
            format!("{} is a folder, not a configuration file", path.display()),
            "give the path of the wrath.toml file inside it, for example --config <folder>/wrath.toml",
        ));
    }
    let file = std::fs::File::open(path).map_err(io)?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(problem(
            format!(
                "{} is larger than {} MB, so it is not a configuration file the hub can read",
                path.display(),
                MAX_CONFIG_BYTES / (1024 * 1024)
            ),
            "check that the path names your wrath.toml",
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        problem(
            format!("{} is not plain UTF-8 text", path.display()),
            "save the file as UTF-8 text (not UTF-16) in your editor",
        )
    })
}

/// Returns `true` for a well-formed `secret://` vault handle.
pub fn is_vault_handle(value: &str) -> bool {
    let Some(rest) = value.trim().strip_prefix(SECRET_REFERENCE_PREFIX) else {
        return false;
    };
    if rest.is_empty() || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match rest.strip_prefix("adapters/") {
        Some(after) => after
            .split_once('/')
            .is_some_and(|(adapter, name)| !adapter.is_empty() && !name.is_empty() && !name.contains('/')),
        None => !rest.contains('/'),
    }
}

/// How the hub writes its log lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// `HH:MM:SS LEVEL message`, for people and the system journal.
    #[default]
    Human,
    /// One JSON object per line, for log collectors.
    Json,
}

/// House-safety profile that governs how much the daemon may write.
///
/// [`SafetyProfile::Standard`] is a normal Wrath installation: the daemon owns
/// the Paths it mounts and writes Events into them.
///
/// [`SafetyProfile::SideBySideReadonly`] is the "mirror an existing controller,
/// never touch it" mode: every upstream Adapter must be passive, so the existing
/// house system stays untouched and can be reverted instantly by stopping the
/// daemon. [`DaemonConfig::validate`] fails closed when a write-capable section
/// is enabled under this profile. The only sections allowed to be enabled are:
///
/// - passive / read-only / onboarding Adapters: `vault`, `recorder`, `clock`,
///   `sun`, `weather`, `discovery`, `setup`, `presence`, `energy`, `notify`,
///   `diagnostics`, `calendar`, `http`, `unifi`, `ble`, `frigate`, `solar`,
///   `ups`, `powercalc`, `health` and `room_presence`;
/// - `ha_bridge` with `read_only = true`.
///
/// `http` is passive with respect to the house: it only receives inbound webhooks and
/// polls outbound JSON, and every Event it produces is tagged `ExternalUntrusted`, so
/// it can never actuate anything by itself. It is refused under this profile only
/// indirectly, through the sections that would consume its Events.
///
/// `unifi` and `ble` are passive for the same reason. The UniFi Adapter is read-only by
/// construction — it accepts no Request, exposes no actuator and never carries video, so
/// mirroring an existing controller through it writes nothing. The BLE Adapter is a
/// passive advertisement decoder with no egress at all: it reads what is already on the
/// air (or on the bus under `ble.bus_source_glob`) and emits sensor facts.
///
/// `frigate`, `solar` and `ups` are read-only in the same sense: none of the three
/// accepts a Request schema or exposes an actuator. Frigate publishes motion, detection
/// and doorbell facts and credential-free snapshot metadata; solar publishes meter and
/// inverter readings; UPS publishes unit status, battery and power. A mirror that reads
/// them writes nothing to the house.
///
/// `powercalc`, `health` and `room_presence` are observers too. PowerCalc only derives
/// `power@1` and `energy@1` estimates from facts it is granted, Health only summarises
/// battery and liveness facts, and Room Presence only maps existing BLE advertisements to
/// room occupancy. None of them accepts a Request that actuates another Thing, so a
/// mirror that reads them writes nothing to the house.
///
/// `alarm`, `adaptive_lighting` and `scheduler` can actuate — an alarm sounds sirens and
/// sends notifications, adaptive lighting requests brightness and colour temperature, and
/// a schedule dispatches arbitrary Requests — so all three are refused under this profile.
///
/// `setup` is optional in this mode. Its steps only contact strictly local
/// targets, but a Hue or Lutron link-button pairing still presses the local
/// bridge's pairing button and stores the local bridge key it hands back, so
/// leave it disabled when the house system must stay completely untouched.
///
/// `diagnostics` only observes the bus and answers a redacted bundle export on
/// its own prefix; `calendar` only polls a feed and never accepts a command.
/// Neither can write to the house.
///
/// Everything that can write to, or actuate, the house is refused: `flows`,
/// `hue`, `lutron`, `insteon`, `homekit`, `homekit_controller`, `mqtt`,
/// `esphome`, `zwave`, `matter`, `aladdin`, `federation.hub`,
/// `federation.edge`, `config`, `backup`, `helpers`, `shelly`, `media`,
/// `camera`, `voice`, `zigbee`, `sonos`, `tplink`, `wled`, `lifx`, `appletv`,
/// `cast`, `tv`, `tuya`, `ev`, `irrigation`, `vacuum`, `alarm`,
/// `adaptive_lighting`, `powercalc`, `health`, `scheduler`, `room_presence`,
/// `nest`, `sonoff`, `meross`, `govee`, `wiz`, `bambu` and `hvac`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SafetyProfile {
    /// Normal operation: Wrath may write to the Paths it owns.
    #[default]
    Standard,
    /// Mirror-only operation: upstream Adapters must never write to the house.
    SideBySideReadonly,
}

/// Errors produced while loading, expanding or validating daemon configuration.
///
/// Error messages name the offending field or variable but never echo a secret
/// value.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The configuration file could not be read.
    #[error("failed to read configuration file '{path}': {source}")]
    Io {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The configuration file is something the hub cannot read as a configuration: a folder,
    /// an endless file, or text that is not UTF-8.
    #[error("{problem}")]
    File {
        /// The file named.
        path: PathBuf,
        /// What is wrong with it.
        problem: String,
        /// What to do.
        fix: String,
    },
    /// The document is not valid TOML or does not match the schema.
    #[error("invalid TOML configuration: {0}")]
    Parse(#[from] toml::de::Error),
    /// An environment placeholder is malformed (bad name, unclosed brace).
    #[error("invalid environment variable placeholder: {0}")]
    InvalidEnvSyntax(String),
    /// A required environment variable is unset or empty and has no default.
    #[error("required environment variable '{0}' is not set")]
    MissingEnvVar(String),
    /// A field refers to an environment variable that is not set.
    #[error("{} uses ${{{var}}}, but that environment variable is not set", field_label(field))]
    MissingEnvVarInField {
        /// Dotted path of the field, e.g. `hue.application_key`.
        field: String,
        /// The unset variable.
        var: String,
    },
    /// A secret-bearing field contained a literal value or unresolved reference.
    #[error(
        "{} holds a secret written directly in the file; use an ${{ENV_VAR}} placeholder or a secret:// vault handle instead",
        field_label(field)
    )]
    PlaintextSecretInConfig {
        /// Dotted path of the offending field (e.g. `daemon.root_token`).
        field: String,
    },
    /// The configuration parsed but violates a semantic invariant.
    #[error("invalid configuration: {0}")]
    Validation(String),
}

/// Expands `${VAR}` and `${VAR:-default}` placeholders using the process
/// environment.
///
/// `$$` produces a literal `$`. A variable that is unset **or empty** falls
/// back to its default, and fails with [`ConfigError::MissingEnvVar`] when no
/// default was supplied. Expansion is single-pass: values coming from the
/// environment are never re-scanned for further placeholders.
pub fn expand_env_vars(input: &str) -> Result<String, ConfigError> {
    expand_env_vars_with(input, |name| std::env::var(name).ok())
}

/// Expands placeholders using a caller-supplied environment lookup.
///
/// This is the testable form of [`expand_env_vars`]. The lookup receives the
/// bare variable name (without `${`, `}` or any default).
pub fn expand_env_vars_with<F>(input: &str, lookup: F) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    expand_inner(input, &lookup)
}

fn expand_inner<F>(input: &str, lookup: &F) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String> + ?Sized,
{
    let mut out = String::with_capacity(input.len());
    let mut index = 0usize;

    while index < input.len() {
        let Some(ch) = input[index..].chars().next() else {
            break;
        };

        if ch != '$' {
            out.push(ch);
            index += ch.len_utf8();
            continue;
        }

        let rest = &input[index..];
        if rest.starts_with("$$") {
            out.push('$');
            index += 2;
            continue;
        }

        let Some(after_open) = rest.strip_prefix("${") else {
            // A lone `$` is not a placeholder; keep it verbatim.
            out.push('$');
            index += 1;
            continue;
        };

        let Some(close) = after_open.find('}') else {
            return Err(ConfigError::InvalidEnvSyntax(
                "unclosed '${' placeholder".to_string(),
            ));
        };

        let content = &after_open[..close];
        index += 2 + close + 1;

        let (name, default) = match content.split_once(ENV_DEFAULT_SEPARATOR) {
            Some((name, default)) => (name, Some(default)),
            None => (content, None),
        };

        if !is_valid_env_name(name) {
            return Err(ConfigError::InvalidEnvSyntax(format!(
                "invalid environment variable name '{name}'"
            )));
        }

        match (lookup(name).filter(|value| !value.is_empty()), default) {
            (Some(value), _) => out.push_str(&value),
            (None, Some(default)) => out.push_str(default),
            (None, None) => return Err(ConfigError::MissingEnvVar(name.to_string())),
        }
    }

    Ok(out)
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_strict_env_placeholder(value: &str) -> bool {
    value
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        .is_some_and(|name| !name.contains(ENV_DEFAULT_SEPARATOR) && is_valid_env_name(name))
}

/// Renders `hue.application_key` as `[hue] application_key`.
pub fn field_label(dotted: &str) -> String {
    match dotted.split_once('.') {
        Some((section, field)) => format!("[{section}] {field}"),
        None => format!("[{dotted}]"),
    }
}

fn lookup_path<'a>(root: &'a toml::Value, path: &[&str]) -> Option<&'a toml::Value> {
    let mut current = root;
    for key in path {
        current = current.as_table()?.get(*key)?;
    }
    Some(current)
}

/// Fails closed if any secret-bearing field holds a literal value or unexpanded
/// `secret://` string. Every secret in `SECRET_FIELDS` MUST be supplied via an
/// `${ENV_VAR}` placeholder (never a hardcoded literal or unresolved handle).
/// Refuses a document written by a newer hub: a top-level `version` above the one this hub
/// reads. It is never loaded half-understood.
fn refuse_newer_file(value: &toml::Value, raw: &str) -> Result<(), ConfigError> {
    if value.get("version").is_none() {
        return Ok(());
    }
    match wrath_adapter_config::kept::newer_version(raw) {
        Some((version, line)) => Err(ConfigError::File {
            path: PathBuf::new(),
            problem: format!(
                "line {line}: {}",
                wrath_adapter_config::kept::newer_version_sentence(version)
            ),
            fix: "run the newer Wrath that wrote it, or put back the file this hub wrote (`wrathd init` writes a fresh one)".to_string(),
        }),
        None => Ok(()),
    }
}

fn reject_plaintext_secrets(root: &toml::Value) -> Result<(), ConfigError> {
    for path in SECRET_FIELDS {
        let Some(value) = lookup_path(root, path) else {
            continue;
        };
        let Some(text) = value.as_str() else {
            // Non-string values are rejected by typed deserialization.
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let vault_handle_ok = VAULT_HANDLE_SECRET_FIELDS.contains(path) && is_vault_handle(trimmed);
        if !is_strict_env_placeholder(trimmed) && !vault_handle_ok {
            return Err(ConfigError::PlaintextSecretInConfig {
                field: path.join("."),
            });
        }
    }

    reject_plaintext_presence_webhook_secrets(root)?;
    reject_plaintext_camera_passwords(root)?;
    reject_plaintext_http_webhook_secrets(root)?;

    Ok(())
}

/// Rejects literal per-webhook HMAC secrets.
///
/// `http.webhooks` is an array of tables, so the generic typed-path check cannot
/// enumerate it. Every non-empty `secret` MUST be a strict `${ENV_VAR}` placeholder:
/// a raw shared secret in the file is unrecoverable from history, and the webhook
/// receiver needs the cleartext in-process to verify the HMAC.
fn reject_plaintext_http_webhook_secrets(root: &toml::Value) -> Result<(), ConfigError> {
    let Some(value) = lookup_path(root, &["http", "webhooks"]) else {
        return Ok(());
    };
    let Some(webhooks) = value.as_array() else {
        // A non-array is rejected by typed deserialization.
        return Ok(());
    };

    for (index, webhook) in webhooks.iter().enumerate() {
        let Some(table) = webhook.as_table() else {
            continue;
        };
        let Some(secret) = table.get("secret") else {
            continue;
        };
        let field = format!("http.webhooks[{index}].secret");
        let Some(text) = secret.as_str() else {
            // A non-string value is never a valid `${ENV_VAR}` placeholder.
            return Err(ConfigError::PlaintextSecretInConfig { field });
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_strict_env_placeholder(trimmed) {
            return Err(ConfigError::PlaintextSecretInConfig { field });
        }
    }

    Ok(())
}

/// Rejects literal per-camera ONVIF passwords.
///
/// `camera.cameras` is an array of tables, so the generic typed-path check cannot
/// enumerate it. Every non-empty `password` MUST be a strict `${ENV_VAR}`
/// placeholder: a camera credential in the file would be unrecoverable from
/// history, and the ONVIF backend needs the cleartext in-process.
fn reject_plaintext_camera_passwords(root: &toml::Value) -> Result<(), ConfigError> {
    let Some(value) = lookup_path(root, &["camera", "cameras"]) else {
        return Ok(());
    };
    let Some(cameras) = value.as_array() else {
        // A non-array is rejected by typed deserialization.
        return Ok(());
    };

    for (index, camera) in cameras.iter().enumerate() {
        let Some(table) = camera.as_table() else {
            continue;
        };
        let Some(password) = table.get("password") else {
            continue;
        };
        let field = format!("camera.cameras[{index}].password");
        let Some(text) = password.as_str() else {
            // A non-string value is never a valid `${ENV_VAR}` placeholder.
            return Err(ConfigError::PlaintextSecretInConfig { field });
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        // A vault handle is resolved by the hub when it starts the camera.
        if !is_strict_env_placeholder(trimmed) && !is_vault_handle(trimmed) {
            return Err(ConfigError::PlaintextSecretInConfig { field });
        }
    }

    Ok(())
}

/// Rejects literal per-person presence webhook secrets.
///
/// `presence.webhook_secrets` is a table of named HMAC keys, so the generic
/// typed-path check cannot enumerate it. Accept environment placeholders and
/// vault names scoped to Presence, never literal signing keys.
fn reject_plaintext_presence_webhook_secrets(root: &toml::Value) -> Result<(), ConfigError> {
    let Some(value) = lookup_path(root, &["presence", "webhook_secrets"]) else {
        return Ok(());
    };
    let Some(table) = value.as_table() else {
        // A non-table is rejected by typed deserialization.
        return Ok(());
    };

    let mut names: Vec<&String> = table.keys().collect();
    names.sort();

    for name in names {
        let field = format!("presence.webhook_secrets.{name}");
        let Some(text) = table[name].as_str() else {
            // A non-string value is never a valid `${ENV_VAR}` placeholder.
            return Err(ConfigError::PlaintextSecretInConfig { field });
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let handle = trimmed.strip_prefix(SECRET_REFERENCE_PREFIX)
            .map(|name| name.strip_prefix("adapters/presence/").unwrap_or(name))
            .is_some_and(wrath_adapter_vault::is_valid_secret_name);
        if !is_strict_env_placeholder(trimmed) && !handle {
            return Err(ConfigError::PlaintextSecretInConfig { field });
        }
    }

    Ok(())
}

/// Returns `true` for a table that explicitly says `enabled = false`.
fn is_disabled_table(table: &toml::map::Map<String, toml::Value>) -> bool {
    matches!(table.get("enabled"), Some(toml::Value::Boolean(false)))
}

fn expand_value<F>(value: &mut toml::Value, lookup: &F) -> Result<(), ConfigError>
where
    F: Fn(&str) -> Option<String> + ?Sized,
{
    expand_value_at(value, lookup, &mut Vec::new())
}

fn expand_value_at<F>(
    value: &mut toml::Value,
    lookup: &F,
    path: &mut Vec<String>,
) -> Result<(), ConfigError>
where
    F: Fn(&str) -> Option<String> + ?Sized,
{
    match value {
        toml::Value::String(text) => {
            let expanded = expand_inner(text, lookup).map_err(|err| match err {
                ConfigError::MissingEnvVar(var) if !path.is_empty() => {
                    ConfigError::MissingEnvVarInField {
                        field: path.join("."),
                        var,
                    }
                }
                other => other,
            })?;
            *text = expanded;
        }
        toml::Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                let label = match path.pop() {
                    Some(last) => format!("{last}[{index}]"),
                    None => format!("[{index}]"),
                };
                path.push(label);
                let result = expand_value_at(item, lookup, path);
                if let Some(label) = path.pop() {
                    let base = label.split('[').next().unwrap_or_default().to_string();
                    path.push(base);
                }
                result?;
            }
        }
        toml::Value::Table(table) => {
            // A turned-off section never needs its environment variables.
            if is_disabled_table(table) {
                return Ok(());
            }
            for (key, item) in table.iter_mut() {
                path.push(key.clone());
                let result = expand_value_at(item, lookup, path);
                path.pop();
                result?;
            }
        }
        toml::Value::Integer(_)
        | toml::Value::Float(_)
        | toml::Value::Boolean(_)
        | toml::Value::Datetime(_) => {}
    }
    Ok(())
}

/// Top-level daemon configuration document.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    /// Manifest-backed sections in wrath.toml and the hub's managed files.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub integrations: BTreeMap<String, crate::driver::DriverSettings>,
    /// Core daemon identity and storage settings.
    pub daemon: DaemonSection,
    /// Optional local-only error log collection settings.
    pub error_logs: Option<ErrorLogsSection>,
    /// Optional encrypted Vault section.
    pub vault: Option<VaultSection>,
    /// Optional Event recorder section.
    pub recorder: Option<RecorderSection>,
    /// Optional clock Adapter section.
    pub clock: Option<ClockSection>,
    /// Optional sun Adapter section.
    pub sun: Option<SunSection>,
    /// Optional weather Adapter section (Met.no / NWS).
    pub weather: Option<WeatherSection>,
    /// Declarative Flow definitions.
    pub flows: FlowsSection,
    /// Optional HA bridge Adapter section.
    pub ha_bridge: Option<HaBridgeSection>,
    /// Optional Hue Adapter section.
    pub hue: Option<HueSection>,
    /// Optional Lutron Adapter section.
    pub lutron: Option<LutronSection>,
    /// Optional Insteon Adapter section.
    pub insteon: Option<InsteonSection>,
    /// Optional HomeKit Adapter section.
    pub homekit: Option<HomeKitSection>,
    /// Optional MQTT Adapter section.
    pub mqtt: Option<MqttSection>,
    /// Optional Aladdin Adapter section.
    pub aladdin: Option<AladdinSection>,
    /// Optional discovery Adapter section.
    pub discovery: Option<DiscoverySection>,
    /// Optional federation hub/edge section.
    pub federation: Option<FederationSection>,
    /// Optional guided-setup Adapter section.
    pub setup: Option<SetupSection>,
    /// Optional HomeKit controller (accessory-mode) Adapter section.
    ///
    /// Kept for backwards compatibility with a single-accessory deployment; use
    /// [`DaemonConfig::homekit_controllers`] for several accessories.
    pub homekit_controller: Option<HomeKitControllerSection>,
    /// Additional HomeKit controller (accessory-mode) Adapter sections.
    ///
    /// Every entry is a fully independent Controller instance with its own pairing
    /// store, owned prefix and target, so one daemon can mirror several HomeKit
    /// accessories or bridges at once. [`DaemonConfig::all_homekit_controllers`]
    /// returns this list followed by the legacy single section.
    #[serde(default)]
    pub homekit_controllers: Vec<HomeKitControllerSection>,
    /// Optional unified HTTP (webhook + poller) Adapter section.
    pub http: Option<HttpSection>,
    /// Optional ESPHome native-API Adapter section.
    pub esphome: Option<EsphomeSection>,
    /// Optional Z-Wave JS server Adapter section.
    pub zwave: Option<ZwaveSection>,
    /// Optional Matter WebSocket Adapter section.
    pub matter: Option<MatterSection>,
    /// Optional notification Adapter section.
    pub notify: Option<NotifySection>,
    /// Optional presence Adapter section.
    pub presence: Option<PresenceSection>,
    /// Optional energy Adapter section.
    pub energy: Option<EnergySection>,
    /// Optional modular configuration Adapter section (`home.toml` / `rooms.toml` / `flows/`).
    pub config: Option<ConfigAdapterSection>,
    /// Optional encrypted-backup Adapter section.
    pub backup: Option<BackupSection>,
    /// Optional passive diagnostics Adapter section.
    pub diagnostics: Option<DiagnosticsSection>,
    /// Optional helpers Adapter section (input helpers, groups, meters, aggregates).
    pub helpers: Option<HelpersSection>,
    /// Optional Shelly Gen2/3 Adapter section.
    pub shelly: Option<ShellySection>,
    /// Optional HTTP/JSON media-player Adapter section.
    pub media: Option<MediaSection>,
    /// Optional read-only calendar Adapter section.
    pub calendar: Option<CalendarSection>,
    /// Optional ONVIF/RTSP camera Adapter section.
    pub camera: Option<CameraSection>,
    /// Optional four-stage voice pipeline section.
    pub voice: Option<VoiceSection>,
    /// Optional Zigbee2MQTT Adapter section.
    pub zigbee: Option<ZigbeeSection>,
    /// Optional Sonos UPnP/SOAP Adapter section.
    pub sonos: Option<SonosSection>,
    /// Optional TP-Link Kasa / Tapo Adapter section.
    pub tplink: Option<TplinkSection>,
    /// Optional WLED Adapter section.
    pub wled: Option<WledSection>,
    /// Optional LIFX LAN UDP Adapter section.
    pub lifx: Option<LifxSection>,
    /// Optional Apple TV / AirPlay 2 Adapter section.
    pub appletv: Option<AppleTvSection>,
    /// Optional Google Cast (CastV2) Adapter section.
    pub cast: Option<CastSection>,
    /// Optional read-only UniFi OS Network & Protect Adapter section.
    pub unifi: Option<UnifiSection>,
    /// Optional passive Bluetooth Low Energy sensor decoder Adapter section.
    pub ble: Option<BleSection>,
    /// Optional Smart TV (webOS / Tizen / Bravia / Roku) Adapter section.
    pub tv: Option<TvSection>,
    /// Optional Tuya local LAN Adapter section.
    pub tuya: Option<TuyaSection>,
    /// Optional read-only Frigate NVR / Reolink camera Adapter section.
    pub frigate: Option<FrigateSection>,
    /// Optional read-only local solar and smart-meter Adapter section.
    pub solar: Option<SolarSection>,
    /// Optional local EV charger (OCPP 1.6J / OpenEVSE) Adapter section.
    pub ev: Option<EvSection>,
    /// Optional OpenSprinkler irrigation Adapter section.
    pub irrigation: Option<IrrigationSection>,
    /// Optional Valetudo robot vacuum Adapter section.
    pub vacuum: Option<VacuumSection>,
    /// Optional read-only Network UPS Tools Adapter section.
    pub ups: Option<UpsSection>,
    /// Optional security and alarm panel Adapter section.
    pub alarm: Option<AlarmSection>,
    /// Optional Circadian Adaptive Lighting Adapter section.
    pub adaptive_lighting: Option<AdaptiveLightingSection>,
    /// Optional virtual power and energy estimator Adapter section.
    pub powercalc: Option<PowerCalcSection>,
    /// Optional passive home health and diagnostics Adapter section.
    pub health: Option<HealthSection>,
    /// Optional weekly schedule and waste collection Adapter section.
    pub scheduler: Option<SchedulerSection>,
    /// Optional passive room-presence Adapter section.
    pub room_presence: Option<RoomPresenceSection>,
    /// Optional Google Nest SDM OAuth Adapter section.
    pub nest: Option<NestSection>,
    /// Optional Sonoff LAN / eWeLink DIY Adapter section.
    pub sonoff: Option<SonoffSection>,
    /// Optional Meross LAN Adapter section.
    pub meross: Option<MerossSection>,
    /// Optional Govee LAN light Adapter section.
    pub govee: Option<GoveeSection>,
    /// Optional WiZ LAN light and plug Adapter section.
    pub wiz: Option<WizSection>,
    /// Optional Bambu Lab LAN-mode printer Adapter section.
    pub bambu: Option<BambuSection>,
    /// Optional local HVAC and thermal-comfort Adapter section.
    pub hvac: Option<HvacSection>,
    /// The names each integration's listed devices were given, exactly as typed, by integration
    /// id and then by the id each device is kept by. They come from the settings saved by the
    /// app or the wrath command (`[device_names]`), never from wrath.toml, and each listed
    /// device publishes its own (see [`crate::typed_names`]).
    #[serde(skip)]
    pub typed_names: BTreeMap<String, BTreeMap<String, String>>,
}

impl DaemonConfig {
    /// Loads and validates a configuration file.
    ///
    /// Every file the hub writes follows `[daemon] data_dir` unless the file names it, and a
    /// relative path written in the file is read from the folder the file is in, never from
    /// the folder the hub was started in.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_with_env(path, |name| std::env::var(name).ok())
    }

    /// Loads and validates a configuration file using a caller-supplied environment lookup.
    pub fn load_with_env<F>(path: &Path, lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw = read_config_file(path)?;
        let mut config = Self::parse_unvalidated(&raw, lookup)?;
        config.resolve_relative_paths(&config_folder(path));
        config.validate()?;
        Ok(config)
    }

    /// Makes every relative path in the configuration relative to `base`, the folder the
    /// configuration file is in.
    pub fn resolve_relative_paths(&mut self, base: &Path) {
        let fix = |path: &mut PathBuf| {
            if !path.as_os_str().is_empty() && path.is_relative() {
                *path = base.join(&*path);
            }
        };
        fix(&mut self.daemon.data_dir);
        fix(&mut self.daemon.state_db);
        if let Some(path) = self.daemon.root_token_file.as_mut() {
            fix(path);
        }
        if let Some(path) = self.daemon.ui_dir.as_mut() {
            fix(path);
        }
        if let Some(vault) = self.vault.as_mut() {
            fix(&mut vault.path);
        }
        if let Some(path) = self.recorder.as_mut().and_then(|r| r.db_path.as_mut()) {
            fix(path);
        }
        if let Some(path) = self.hue.as_mut().and_then(|h| h.pinned_ca_pem_path.as_mut()) {
            fix(path);
        }
        if let Some(lutron) = self.lutron.as_mut() {
            fix(&mut lutron.ca_cert_path);
            fix(&mut lutron.client_cert_path);
            fix(&mut lutron.client_key_path);
        }
        if let Some(homekit) = self.homekit.as_mut() {
            fix(&mut homekit.pairing_store_path);
        }
        if let Some(path) = self.mqtt.as_mut().and_then(|m| m.ca_pem_path.as_mut()) {
            fix(path);
        }
        if let Some(matter) = self.matter.as_mut() {
            if let Some(path) = matter.paa_trust_dir.as_mut() {
                fix(path);
            }
            if let Some(path) = matter.cd_trust_dir.as_mut() {
                fix(path);
            }
        }
        if let Some(controller) = self.homekit_controller.as_mut() {
            fix(&mut controller.pairing_store_path);
        }
        for controller in &mut self.homekit_controllers {
            fix(&mut controller.pairing_store_path);
        }
        if let Some(path) = self.config.as_mut().and_then(|c| c.root.as_mut()) {
            fix(path);
        }
        if let Some(backup) = self.backup.as_mut() {
            if let Some(path) = backup.archive_dir.as_mut() {
                fix(path);
            }
            for path in &mut backup.restore_roots {
                fix(path);
            }
        }
    }

    /// Puts every storage file the document does not name inside `[daemon] data_dir`.
    fn place_unnamed_files(&mut self, named: &NamedFiles) {
        let data_dir = self.daemon.data_dir.clone();
        if !named.state_db {
            self.daemon.state_db = data_dir.join(STATE_DB_FILE);
        }
        if let Some(vault) = self.vault.as_mut() {
            if !named.vault_path {
                vault.path = data_dir.join(VAULT_FILE);
            }
        }
        if let Some(homekit) = self.homekit.as_mut() {
            if !named.homekit_pairings {
                homekit.pairing_store_path = data_dir.join(HOMEKIT_PAIRINGS_FILE);
            }
        }
        if let Some(controller) = self.homekit_controller.as_mut() {
            if !named.controller_pairings {
                controller.pairing_store_path = data_dir.join(CONTROLLER_PAIRINGS_FILE);
            }
        }
        for (index, controller) in self.homekit_controllers.iter_mut().enumerate() {
            if !named.controllers_pairings.get(index).copied().unwrap_or(false) {
                controller.pairing_store_path = data_dir.join(CONTROLLER_PAIRINGS_FILE);
            }
        }
    }

    /// The Apple Home pairing file: `[homekit] pairing_store_path` when it was set,
    /// otherwise `<data_dir>/homekit-pairings.json`.
    pub fn homekit_pairing_store(&self) -> PathBuf {
        let default = HomeKitSection::default().pairing_store_path;
        match &self.homekit {
            Some(section) if section.pairing_store_path != default => {
                section.pairing_store_path.clone()
            }
            _ => self.daemon.data_dir.join("homekit-pairings.json"),
        }
    }

    /// Parses and validates a configuration document, expanding placeholders
    /// from the process environment.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        Self::from_toml_str_with_env(raw, |name| std::env::var(name).ok())
    }

    /// Every configured HomeKit controller section, legacy single section first.
    ///
    /// The single `[homekit_controller]` table is kept for backwards compatibility;
    /// `[[homekit_controllers]]` adds any number of further accessories. Callers must
    /// treat the result as "all Controller instances to start", which is exactly what
    /// [`crate::runtime`] does.
    pub fn all_homekit_controllers(&self) -> Vec<&HomeKitControllerSection> {
        let mut all: Vec<&HomeKitControllerSection> = Vec::new();
        if let Some(controller) = &self.homekit_controller {
            all.push(controller);
        }
        all.extend(self.homekit_controllers.iter());
        all
    }

    /// Parses and validates a configuration document using a caller-supplied
    /// environment lookup.
    /// Order of operations is security-significant:
    /// 1. parse the document into a [`toml::Value`] syntax tree,
    /// 2. reject literal secrets on exact typed paths,
    /// 3. expand `${...}` placeholders on string nodes of that tree,
    /// 4. deserialize into [`DaemonConfig`],
    /// 5. run semantic validation.
    pub fn from_toml_str_with_env<F>(raw: &str, lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let config = Self::parse_unvalidated(raw, lookup)?;
        config.validate()?;
        Ok(config)
    }

    /// Steps 1 to 4 of [`Self::from_toml_str_with_env`], without semantic validation.
    ///
    /// Used for one-section documents (the files the app saves), which are validated only
    /// once they are merged into the whole configuration.
    pub(crate) fn parse_unvalidated<F>(raw: &str, lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let mut value: toml::Value = toml::from_str(raw)?;
        refuse_newer_file(&value, raw)?;
        reject_plaintext_secrets(&value)?;
        expand_value(&mut value, &lookup)?;
        let named = NamedFiles::read(&value);
        let mut config: Self = value.try_into()?;
        config.place_unnamed_files(&named);
        Ok(config)
    }

    /// Returns a commented starter document for `data_dir`.
    ///
    /// The document needs no environment variables: the hub keeps its access token in
    /// `<data_dir>/access-token` and seals the vault with `<data_dir>/vault.key`, creating
    /// both on first start. `wrathd init` writes it, and plain `wrathd` writes it when no
    /// configuration exists yet.
    pub fn default_template(data_dir: &str) -> String {
        let data_dir = toml_basic_escape(data_dir);
        format!(
            r#"# Wrath hub configuration.
#
# The hub keeps its access token in {data_dir}/access-token and
# seals saved passwords with a key in {data_dir}/vault.key, so no
# environment variables are needed. After editing, run `wrathd check`.
# Run `wrathd token` for a one-click sign-in link.

[daemon]
# Name of this hub.
bus_id = "home"
# Where the app and web page connect. To allow other devices on your network,
# use "0.0.0.0:{DEFAULT_BIND_PORT}".
bind_addr = "127.0.0.1:{DEFAULT_BIND_PORT}"
data_dir = "{data_dir}"
state_db = "{data_dir}/state.db"
log_level = "info"
# "human" or "json".
log_format = "human"
# Folder with the web app's files. Leave it out to use the copy installed with the hub.
# ui_dir = "/usr/share/wrath/ui"
# The hub answers to localhost and to addresses such as 192.168.1.20. To open it by a name,
# such as wrath.home.arpa or the name of a reverse proxy, list the name here.
# allowed_hosts = ["wrath.home.arpa"]
# The home's time zone, for "at 7 AM" in routines, weekdays, day headers and meter cycles.
# Leave it out to use this computer's. A name from the time zone database:
# time_zone = "Europe/Amsterdam"

[vault]
# Saved passwords and sign-ins for your devices, encrypted on disk.
enabled = true
path = "{data_dir}/vault.bin"

[recorder]
# Activity history.
enabled = true
db_path = "{data_dir}/recorder.db"
max_age_days = 30
max_events = 1000000
purge_interval_secs = 3600

[clock]
enabled = true

[[clock.schedules]]
name = "minute"
interval_ms = 60000
emit_on_start = false

[flows]
# Routines and scenes.
enabled = true
max_concurrent_requests = 64
definitions = []

[discovery]
# Finds supported devices on your network so you can add them.
enabled = true
mdns = true
ssdp = false
max_active_candidates = 128

# Add the hub to Apple Home: uncomment, restart, then run `wrathd homekit` for
# the pairing code. Leave setup_code out and the hub picks one for you.
# [homekit]
# enabled = true
# bind_addr = "[::]:{DEFAULT_HOMEKIT_PORT}"
# bridge_name = "Wrath"
# pairing_store_path = "{data_dir}/homekit-pairings.json"
"#
        )
    }

    /// Checks semantic invariants that typed deserialization cannot express.
    /// Refuses a data folder, or the folder the state database lives in, that is a file (or
    /// sits inside one): the hub could never create it and could not start, and saying only
    /// "File exists" hides why. Read from the disk, so `wrathd check` and the hub's start ask
    /// it, never the reading of the file itself.
    ///
    /// # Errors
    ///
    /// A [`ConfigError::Validation`] naming the setting and the file in the way.
    pub fn check_folders_are_folders(&self) -> Result<(), ConfigError> {
        let mut folders = vec![("[daemon] data_dir", self.daemon.data_dir.clone())];
        if let Some(folder) = self.daemon.state_db.parent() {
            folders.push(("[daemon] state_db", folder.to_path_buf()));
        }
        for (setting, folder) in folders {
            if let Some(file) = folder
                .ancestors()
                .find(|ancestor| std::fs::metadata(ancestor).is_ok_and(|meta| !meta.is_dir()))
            {
                let place = if file == folder.as_path() {
                    String::new()
                } else {
                    format!("needs the folder {}, but ", folder.display())
                };
                return Err(ConfigError::Validation(format!(
                    "{setting} {place}{} is a file, not a folder, so the hub cannot keep its \
                     files there; choose a folder, or move that file away",
                    file.display()
                )));
            }
        }
        Ok(())
    }

    /// Returns the effective `[error_logs]` settings, applying defaults when omitted.
    pub fn error_logs_settings(&self) -> ErrorLogsSection {
        self.error_logs.clone().unwrap_or_default()
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        for id in self.integrations.keys() {
            if !crate::managed::valid_id(id) {
                return Err(ConfigError::Validation("Use a plain integration id under [integrations].".into()));
            }
            if let Some(problem) = crate::plugins::id_problem(id, crate::managed::has_native_section(self, id)) {
                return Err(ConfigError::Validation(problem));
            }
        }
        require_non_empty(&self.daemon.bus_id, "daemon.bus_id")?;
        if self.daemon.bus_id.len() > 128 {
            return Err(ConfigError::Validation(
                "daemon.bus_id must be at most 128 bytes".to_string(),
            ));
        }
        require_non_empty(&self.daemon.log_level, "daemon.log_level")?;
        if !is_log_level(&self.daemon.log_level) {
            return Err(ConfigError::Validation(format!(
                "[daemon] log_level \"{}\" is not a log level, so the hub would leave out its \
                 normal log lines; use \"error\", \"warn\", \"info\", \"debug\" or \"trace\"",
                self.daemon.log_level.trim()
            )));
        }
        if self.daemon.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "daemon.data_dir must not be empty".to_string(),
            ));
        }
        if self.daemon.state_db.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "daemon.state_db must not be empty".to_string(),
            ));
        }
        if let Some(path) = &self.daemon.root_token_file {
            if path.as_os_str().is_empty() {
                return Err(ConfigError::Validation(
                    "daemon.root_token_file must not be empty".to_string(),
                ));
            }
        }
        if let Some(path) = &self.daemon.ui_dir {
            if path.as_os_str().is_empty() {
                return Err(ConfigError::Validation(
                    "daemon.ui_dir must not be empty".to_string(),
                ));
            }
        }
        self.daemon.host_policy()?;
        self.daemon.home_zone()?;

        if let Some(error_logs) = &self.error_logs {
            if !(MIN_ERROR_LOG_MAX_FILE_BYTES..=MAX_ERROR_LOG_MAX_FILE_BYTES)
                .contains(&error_logs.max_file_bytes)
            {
                return Err(ConfigError::Validation(format!(
                    "error_logs.max_file_bytes must be in {MIN_ERROR_LOG_MAX_FILE_BYTES}..={MAX_ERROR_LOG_MAX_FILE_BYTES}"
                )));
            }
        }

        if let Some(vault) = &self.vault {
            // No passphrase is fine: the hub then seals the vault with its own
            // random key in `<data_dir>/vault.key` (see `crate::access`).
            if vault.enabled && vault.path.as_os_str().is_empty() {
                return Err(ConfigError::Validation(
                    "vault.path must not be empty when the Vault is enabled".to_string(),
                ));
            }
        }

        if let Some(recorder) = &self.recorder {
            if recorder.enabled {
                if recorder.purge_interval_secs == 0 {
                    return Err(ConfigError::Validation(
                        "recorder.purge_interval_secs must be greater than zero".to_string(),
                    ));
                }
                if recorder.max_age_days == Some(0) {
                    return Err(ConfigError::Validation(
                        "recorder.max_age_days must be greater than zero".to_string(),
                    ));
                }
                if recorder.max_events == Some(0) {
                    return Err(ConfigError::Validation(
                        "recorder.max_events must be greater than zero".to_string(),
                    ));
                }
                if recorder
                    .db_path
                    .as_ref()
                    .is_some_and(|path| path.as_os_str().is_empty())
                {
                    return Err(ConfigError::Validation(
                        "recorder.db_path must not be empty when set".to_string(),
                    ));
                }
            }
        }

        if let Some(clock) = &self.clock {
            for schedule in &clock.schedules {
                require_non_empty(&schedule.name, "clock.schedules[].name")?;
                if schedule.interval_ms == Some(0) {
                    return Err(ConfigError::Validation(format!(
                        "clock schedule '{}' interval_ms must be greater than zero",
                        schedule.name
                    )));
                }
            }
        }

        if let Some(sun) = &self.sun {
            if !sun.latitude.is_finite() || !(-90.0..=90.0).contains(&sun.latitude) {
                return Err(ConfigError::Validation(format!(
                    "sun.latitude ({}) must be a finite value in [-90, 90]",
                    sun.latitude
                )));
            }
            if !sun.longitude.is_finite() || !(-180.0..=180.0).contains(&sun.longitude) {
                return Err(ConfigError::Validation(format!(
                    "sun.longitude ({}) must be a finite value in [-180, 180]",
                    sun.longitude
                )));
            }
            require_non_empty(&sun.clock_glob, "sun.clock_glob")?;
        }

        if self.flows.max_concurrent_requests == 0 {
            return Err(ConfigError::Validation(
                "flows.max_concurrent_requests must be greater than zero".to_string(),
            ));
        }
        let mut seen_flow_ids: HashSet<&str> = HashSet::new();
        for flow in &self.flows.definitions {
            flow.validate().map_err(|reason| {
                ConfigError::Validation(format!("flow '{}': {reason}", flow.id))
            })?;
            if !seen_flow_ids.insert(flow.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate flow id '{}'",
                    flow.id
                )));
            }
        }

        if let Some(bridge) = &self.ha_bridge {
            if bridge.enabled {
                require_non_empty(&bridge.ws_url, "ha_bridge.ws_url")?;
                require_non_empty(&bridge.token, "ha_bridge.token")?;
                require_path_prefix(&bridge.owned_prefix, "ha_bridge.owned_prefix")?;
            }
        }

        if self.daemon.safety_profile == SafetyProfile::SideBySideReadonly {
            if let Some(bridge) = &self.ha_bridge {
                if bridge.enabled && !bridge.read_only {
                    return Err(ConfigError::Validation(
                        "ha_bridge.read_only must be true when daemon.safety_profile is 'side_by_side_readonly'"
                            .to_string(),
                    ));
                }
            }
            if let Some(section) = first_write_adapter_section(self) {
                return Err(ConfigError::Validation(format!(
                    "[{section}] writes to or actuates the house and must not be enabled when daemon.safety_profile is 'side_by_side_readonly'; allowed sections are vault, recorder, clock, sun, weather, discovery, setup, presence, energy, notify, diagnostics, calendar, frigate, solar, ups, powercalc, health, room_presence, and [ha_bridge] with read_only = true"
                )));
            }
        }

        if let Some(hue) = &self.hue {
            if hue.enabled {
                require_non_empty(&hue.base_url, "hue.base_url")?;
                require_non_empty(&hue.application_key, "hue.application_key")?;
                require_path_prefix(&hue.owned_prefix, "hue.owned_prefix")?;
                if hue
                    .pinned_ca_pem_path
                    .as_ref()
                    .is_some_and(|path| path.as_os_str().is_empty())
                {
                    return Err(ConfigError::Validation(
                        "hue.pinned_ca_pem_path must not be empty when set".to_string(),
                    ));
                }
                if let Some(handle) = hue.pinned_ca_secret.as_deref() {
                    if !is_vault_handle(handle) {
                        return Err(ConfigError::Validation(
                            "hue.pinned_ca_secret must be a secret:// vault handle".to_string(),
                        ));
                    }
                }
            }
        }

        if let Some(lutron) = &self.lutron {
            if lutron.enabled {
                require_non_empty(&lutron.host, "lutron.host")?;
                require_non_empty(&lutron.server_name, "lutron.server_name")?;
                require_path_prefix(&lutron.owned_prefix, "lutron.owned_prefix")?;
                for (field, path) in [
                    ("lutron.ca_cert_path", &lutron.ca_cert_path),
                    ("lutron.client_cert_path", &lutron.client_cert_path),
                    ("lutron.client_key_path", &lutron.client_key_path),
                ] {
                    if path.as_os_str().is_empty() {
                        return Err(ConfigError::Validation(format!(
                            "{field} must not be empty"
                        )));
                    }
                }
                for (field, handle) in [
                    ("lutron.ca_cert_secret", &lutron.ca_cert_secret),
                    ("lutron.client_cert_secret", &lutron.client_cert_secret),
                    ("lutron.client_key_secret", &lutron.client_key_secret),
                ] {
                    if let Some(handle) = handle.as_deref() {
                        if !is_vault_handle(handle) {
                            return Err(ConfigError::Validation(format!(
                                "{field} must be a secret:// vault handle"
                            )));
                        }
                    }
                }
            }
        }

        if let Some(insteon) = &self.insteon {
            if insteon.enabled {
                require_non_empty(&insteon.serial_port, "insteon.serial_port")?;
                require_path_prefix(&insteon.owned_prefix, "insteon.owned_prefix")?;
            }
        }

        if let Some(homekit) = &self.homekit {
            if homekit.exclude.len() > MAX_HOMEKIT_EXCLUSIONS {
                return Err(ConfigError::Validation(format!(
                    "homekit.exclude accepts at most {MAX_HOMEKIT_EXCLUSIONS} paths"
                )));
            }
            for (index, path) in homekit.exclude.iter().enumerate() {
                require_glob(path, &format!("homekit.exclude[{index}]"))?;
            }
            if homekit.enabled {
                require_non_empty(&homekit.bridge_name, "homekit.bridge_name")?;
                require_non_empty(&homekit.host_name, "homekit.host_name")?;
                // An empty code is generated and kept in the pairing store on first start;
                // a vault handle is checked when the hub resolves it.
                if !homekit.setup_code.trim().is_empty() && !is_vault_handle(&homekit.setup_code) {
                    validate_homekit_setup_code(&homekit.setup_code)?;
                }
                require_path_prefix(&homekit.scope, "homekit.scope")?;
                if homekit.pairing_store_path.as_os_str().is_empty() {
                    return Err(ConfigError::Validation(
                        "homekit.pairing_store_path must not be empty".to_string(),
                    ));
                }
            }
        }

        if let Some(mqtt) = &self.mqtt {
            if mqtt.enabled {
                require_non_empty(&mqtt.host, "mqtt.host")?;
                if mqtt.port == 0 {
                    return Err(ConfigError::Validation(
                        "mqtt.port must not be zero".to_string(),
                    ));
                }
                if mqtt.password.is_some()
                    && mqtt.username.as_deref().is_none_or(|u| u.trim().is_empty())
                {
                    return Err(ConfigError::Validation(
                        "mqtt.username must be set when mqtt.password is configured".to_string(),
                    ));
                }
                require_non_empty(&mqtt.client_id, "mqtt.client_id")?;
                require_non_empty(&mqtt.discovery_prefix, "mqtt.discovery_prefix")?;
                require_path_prefix(&mqtt.owned_prefix, "mqtt.owned_prefix")?;
                if mqtt
                    .ca_pem_path
                    .as_ref()
                    .is_some_and(|path| path.as_os_str().is_empty())
                {
                    return Err(ConfigError::Validation(
                        "mqtt.ca_pem_path must not be empty when set".to_string(),
                    ));
                }
                if mqtt.ca_pem_path.is_some() && !mqtt.tls {
                    return Err(ConfigError::Validation(
                        "mqtt.ca_pem_path requires mqtt.tls = true".to_string(),
                    ));
                }
            }
        }

        if let Some(aladdin) = &self.aladdin {
            if aladdin.enabled {
                require_non_empty(&aladdin.api_base_url, "aladdin.api_base_url")?;
                require_non_empty(&aladdin.clock_glob, "aladdin.clock_glob")?;
                require_path_prefix(&aladdin.owned_prefix, "aladdin.owned_prefix")?;
                require_owned_prefix_outside_reserved(
                    &aladdin.owned_prefix,
                    "aladdin.owned_prefix",
                )?;
                if aladdin.confirm_timeout_secs == 0 {
                    return Err(ConfigError::Validation(
                        "aladdin.confirm_timeout_secs must be greater than zero".to_string(),
                    ));
                }
                if aladdin.confirm_poll_interval_ms == 0 {
                    return Err(ConfigError::Validation(
                        "aladdin.confirm_poll_interval_ms must be greater than zero".to_string(),
                    ));
                }
                if aladdin.confirm_poll_interval_ms
                    > aladdin.confirm_timeout_secs.saturating_mul(1_000)
                {
                    return Err(ConfigError::Validation(
                        "aladdin.confirm_poll_interval_ms must not exceed aladdin.confirm_timeout_secs"
                            .to_string(),
                    ));
                }
                for (door_id, path) in &aladdin.friendly_paths {
                    require_non_empty(door_id, "aladdin.friendly_paths door id")?;
                    require_non_empty(path, "aladdin.friendly_paths path")?;
                }
                validate_aladdin_started(aladdin)?;
            }
            if (aladdin.enabled || !aladdin.secret_handle.trim().is_empty())
                && !aladdin.secret_handle.starts_with(SECRET_REFERENCE_PREFIX)
            {
                return Err(ConfigError::Validation(
                    "aladdin.secret_handle must be a secret:// Vault reference".to_string(),
                ));
            }
            if let Some(handle) = aladdin.api_key_secret_handle.as_ref() {
                if !handle.trim().is_empty() && !handle.starts_with(SECRET_REFERENCE_PREFIX) {
                    return Err(ConfigError::Validation(
                        "aladdin.api_key_secret_handle must be a secret:// Vault reference"
                            .to_string(),
                    ));
                }
            }
        }

        if let Some(discovery) = &self.discovery {
            if discovery.enabled && discovery.max_active_candidates == 0 {
                return Err(ConfigError::Validation(
                    "discovery.max_active_candidates must be greater than zero".to_string(),
                ));
            }
        }

        if let Some(federation) = &self.federation {
            if let Some(hub) = &federation.hub {
                if hub.enabled {
                    require_path_prefix(&hub.ws_path, "federation.hub.ws_path")?;
                    let mut seen_peers: HashSet<&str> = HashSet::new();
                    for peer in &hub.peers {
                        require_non_empty(&peer.principal, "federation.hub.peers[].principal")?;
                        require_path_prefix(
                            &peer.mount_prefix,
                            "federation.hub.peers[].mount_prefix",
                        )?;
                        if peer.mount_prefix.trim() == "/" {
                            return Err(ConfigError::Validation(
                                "federation.hub.peers[].mount_prefix must not be '/'".to_string(),
                            ));
                        }
                        if !seen_peers.insert(peer.principal.as_str()) {
                            return Err(ConfigError::Validation(format!(
                                "duplicate federation peer principal '{}'",
                                peer.principal
                            )));
                        }
                    }
                }
            }
            if let Some(edge) = &federation.edge {
                if edge.enabled {
                    require_non_empty(&edge.hub_url, "federation.edge.hub_url")?;
                    require_non_empty(&edge.bearer_token, "federation.edge.bearer_token")?;
                    require_path_prefix(&edge.local_prefix, "federation.edge.local_prefix")?;
                    require_path_prefix(&edge.remote_prefix, "federation.edge.remote_prefix")?;
                }
            }
        }

        if let Some(setup) = &self.setup {
            if setup.enabled {
                require_path_prefix(&setup.owned_prefix, "setup.owned_prefix")?;
                if setup.max_active_flows == 0 {
                    return Err(ConfigError::Validation(
                        "setup.max_active_flows must be greater than zero".to_string(),
                    ));
                }
                if setup.max_discovered_candidates == 0 {
                    return Err(ConfigError::Validation(
                        "setup.max_discovered_candidates must be greater than zero".to_string(),
                    ));
                }
                if setup.allowed_cidrs.is_empty() {
                    return Err(ConfigError::Validation(
                        "setup.allowed_cidrs must not be empty when the setup Adapter is enabled"
                            .to_string(),
                    ));
                }
            }
            for cidr in &setup.allowed_cidrs {
                if !is_strictly_local_cidr(cidr) {
                    return Err(ConfigError::Validation(format!(
                        "setup.allowed_cidrs entry '{cidr}' is not a strictly local CIDR: only loopback, RFC 1918, link-local and IPv6 ULA ranges are allowed"
                    )));
                }
            }
        }

        if let Some(controller) = &self.homekit_controller {
            validate_homekit_controller_section(controller, "homekit_controller")?;
        }
        for (index, controller) in self.homekit_controllers.iter().enumerate() {
            validate_homekit_controller_section(
                controller,
                &format!("homekit_controllers[{index}]"),
            )?;
        }
        // Two Controller instances must never share a pairing store or an owned
        // prefix: they would fight over the same Ed25519 identity and mount the same
        // Wrath Paths twice.
        let all_controllers = self.all_homekit_controllers();
        for (index, controller) in all_controllers.iter().enumerate() {
            for other in all_controllers.iter().skip(index + 1) {
                if controller.pairing_store_path == other.pairing_store_path {
                    return Err(ConfigError::Validation(format!(
                        "homekit_controller pairing_store_path '{}' is used by more than one Controller instance",
                        controller.pairing_store_path.display()
                    )));
                }
                if controller.owned_prefix == other.owned_prefix {
                    return Err(ConfigError::Validation(format!(
                        "homekit_controller owned_prefix '{}' is used by more than one Controller instance",
                        controller.owned_prefix
                    )));
                }
            }
        }

        if let Some(esphome) = &self.esphome {
            if esphome.enabled {
                require_non_empty(&esphome.host, "esphome.host")?;
                if esphome.port == 0 {
                    return Err(ConfigError::Validation(
                        "esphome.port must not be zero".to_string(),
                    ));
                }
                if esphome.max_entities == 0 {
                    return Err(ConfigError::Validation(
                        "esphome.max_entities must be greater than zero".to_string(),
                    ));
                }
                require_path_prefix(&esphome.owned_prefix, "esphome.owned_prefix")?;
            }
        }

        if let Some(zwave) = &self.zwave {
            require_url_hygiene(Some(zwave.server_url.as_str()), "zwave.server_url")?;
            if zwave.enabled {
                require_non_empty(&zwave.server_url, "zwave.server_url")?;
                require_path_prefix(&zwave.owned_prefix, "zwave.owned_prefix")?;
            }
        }

        if let Some(matter) = &self.matter {
            require_url_hygiene(Some(matter.ws_url.as_str()), "matter.ws_url")?;
            if matter.enabled {
                require_path_prefix(&matter.owned_prefix, "matter.owned_prefix")?;
                match matter.mode {
                    MatterMode::Sidecar => {
                        require_non_empty(&matter.ws_url, "matter.ws_url")?;
                    }
                    MatterMode::Native => {
                        if !self.vault.as_ref().is_some_and(|v| v.enabled) {
                            return Err(ConfigError::Validation(
                                "matter.mode is set to native, which needs the vault to store \
                                 Matter keys, but the vault is turned off; set enabled = true \
                                 under [vault], or set mode = \"sidecar\" under [matter]"
                                    .to_string(),
                            ));
                        }
                        if matter
                            .paa_trust_dir
                            .as_ref()
                            .is_some_and(|path| path.as_os_str().is_empty())
                        {
                            return Err(ConfigError::Validation(
                                "matter.paa_trust_dir must not be empty when set".to_string(),
                            ));
                        }
                        if matter
                            .cd_trust_dir
                            .as_ref()
                            .is_some_and(|path| path.as_os_str().is_empty())
                        {
                            return Err(ConfigError::Validation(
                                "matter.cd_trust_dir must not be empty when set".to_string(),
                            ));
                        }
                    }
                }
            }
        }

        if let Some(notify) = &self.notify {
            // Secret handles and URL hygiene are checked even when the Adapter is
            // disabled: a literal credential (or one smuggled into a URL) must
            // never be able to sit in the file and reach a log line via `Debug`.
            for channel in &notify.channels {
                require_secret_handle(
                    channel.secret_handle.as_deref(),
                    "notify.channels[].secret_handle",
                )?;
                require_secret_handle(
                    channel.user_secret_handle.as_deref(),
                    "notify.channels[].user_secret_handle",
                )?;
                require_url_hygiene(channel.url.as_deref(), "notify.channels[].url")?;
            }

            if notify.enabled {
                require_path_prefix(&notify.owned_prefix, "notify.owned_prefix")?;
                require_non_empty(&notify.default_channel, "notify.default_channel")?;
                if !notify.allowed_cidrs.is_empty() && !notify.allowed_hosts.is_empty() {
                    return Err(ConfigError::Validation(
                        "notify may set allowed_cidrs or allowed_hosts, not both".to_string(),
                    ));
                }
                if notify.channels.is_empty() {
                    return Err(ConfigError::Validation(
                        "notify.channels must not be empty when the Adapter is enabled".to_string(),
                    ));
                }
                let mut seen_channels: HashSet<&str> = HashSet::new();
                for channel in &notify.channels {
                    require_non_empty(&channel.name, "notify.channels[].name")?;
                    if !seen_channels.insert(channel.name.as_str()) {
                        return Err(ConfigError::Validation(format!(
                            "duplicate notify channel name '{}'",
                            channel.name
                        )));
                    }
                    match channel.kind {
                        NotifyChannelKind::Ntfy => {
                            require_non_empty_option(
                                channel.url.as_deref(),
                                "notify.channels[].url",
                            )?;
                            require_non_empty_option(
                                channel.topic.as_deref(),
                                "notify.channels[].topic",
                            )?;
                        }
                        NotifyChannelKind::Webhook => {
                            require_non_empty_option(
                                channel.url.as_deref(),
                                "notify.channels[].url",
                            )?;
                            require_non_empty_option(
                                channel.secret_handle.as_deref(),
                                "notify.channels[].secret_handle",
                            )?;
                        }
                        NotifyChannelKind::Pushover => {
                            require_non_empty_option(
                                channel.secret_handle.as_deref(),
                                "notify.channels[].secret_handle",
                            )?;
                            require_non_empty_option(
                                channel.user_secret_handle.as_deref(),
                                "notify.channels[].user_secret_handle",
                            )?;
                        }
                        NotifyChannelKind::Mock => {}
                    }
                }
                if !seen_channels.contains(notify.default_channel.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "notify.default_channel '{}' does not match any configured channel",
                        notify.default_channel
                    )));
                }
            }
        }

        if let Some(presence) = &self.presence {
            if presence.enabled {
                require_path_prefix(&presence.owned_prefix, "presence.owned_prefix")?;
                for zone in &presence.zones {
                    require_non_empty(&zone.name, "presence.zones[].name")?;
                    if !zone.lat.is_finite() || !(-90.0..=90.0).contains(&zone.lat) {
                        return Err(ConfigError::Validation(format!(
                            "presence zone '{}' lat ({}) must be a finite value in [-90, 90]",
                            zone.name, zone.lat
                        )));
                    }
                    if !zone.lon.is_finite() || !(-180.0..=180.0).contains(&zone.lon) {
                        return Err(ConfigError::Validation(format!(
                            "presence zone '{}' lon ({}) must be a finite value in [-180, 180]",
                            zone.name, zone.lon
                        )));
                    }
                    if !zone.radius_m.is_finite() || zone.radius_m <= 0.0 {
                        return Err(ConfigError::Validation(format!(
                            "presence zone '{}' radius_m ({}) must be a finite value greater than zero",
                            zone.name, zone.radius_m
                        )));
                    }
                }
                let unifi = self.unifi.as_ref().filter(|section| section.enabled);
                let clients = unifi.map_or(&[][..], |section| section.tracked_clients.as_slice());
                let mut macs = HashSet::new();
                if clients.len() + presence.wifi_macs.len() > wrath_adapter_unifi::MAX_TRACKED_CLIENTS {
                    return Err(ConfigError::Validation("too many tracked Wi-Fi clients".into()));
                }
                for (person, raw) in &presence.wifi_macs {
                    let mac = wrath_adapter_unifi::MacAddress::parse(raw).map_err(|_| {
                        ConfigError::Validation("presence.wifi_macs needs a MAC address".into())
                    })?;
                    if !presence.people.contains(person)
                        || !wrath_adapter_presence::is_valid_person_slug(person)
                        || !macs.insert(mac)
                        || clients.iter().any(|client| {
                            client.person.trim() == person || wrath_adapter_unifi::MacAddress::parse(&client.mac).ok() == Some(mac)
                        })
                    {
                        return Err(ConfigError::Validation(
                            "Use one Wi-Fi address per tracked person across Presence and UniFi.".into(),
                        ));
                    }
                }
                if presence.webhook_bind.is_some() && presence.webhook_secrets.is_empty() {
                    return Err(ConfigError::Validation(
                        "presence.webhook_secrets must not be empty when presence.webhook_bind is set"
                            .to_string(),
                    ));
                }
            }
        }

        if let Some(energy) = &self.energy {
            if energy.enabled {
                require_path_prefix(&energy.owned_prefix, "energy.owned_prefix")?;
                require_non_empty(&energy.subscribe_glob, "energy.subscribe_glob")?;
                require_non_empty(&energy.currency, "energy.currency")?;
                if let Some(path) = &energy.price_source {
                    require_wrath_path(path, "energy.price_source")?;
                }
                if let Some(offset) = energy.utc_offset_minutes.filter(|o| !(-720..=840).contains(o)) {
                    return Err(ConfigError::Validation(format!(
                        "energy.utc_offset_minutes ({offset}) must be in [-720, 840]"
                    )));
                }
                require_non_negative_rate(
                    energy.default_import_rate,
                    "energy.default_import_rate",
                )?;
                require_non_negative_rate(
                    energy.default_export_rate,
                    "energy.default_export_rate",
                )?;
                for binding in &energy.bindings {
                    require_non_empty(&binding.glob, "energy.bindings[].glob")?;
                    require_non_empty(&binding.role, "energy.bindings[].role")?;
                    if !ENERGY_BINDING_ROLES.contains(&binding.role.as_str()) {
                        return Err(ConfigError::Validation(format!(
                            "energy binding '{}' role '{}' must be one of {}",
                            binding.glob,
                            binding.role,
                            ENERGY_BINDING_ROLES.join(", ")
                        )));
                    }
                }
            }
        }

        // Operator-chosen Adapter names become `/adapters/<name>` principals, so
        // they must be unique across every section and never reuse a built-in one.
        let mut adapter_names: HashSet<String> = HashSet::new();

        if let Some(section) = &self.config {
            validate_config_adapter_section(section, &self.daemon.data_dir)?;
        }

        if let Some(section) = &self.backup {
            validate_backup_section(self, section)?;
        }

        if let Some(section) = &self.diagnostics {
            validate_diagnostics_section(section)?;
        }

        if let Some(section) = &self.helpers {
            validate_helpers_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.shelly {
            validate_shelly_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.media {
            validate_media_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.calendar {
            validate_calendar_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.http {
            validate_http_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.camera {
            validate_camera_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.voice {
            validate_voice_section(section)?;
        }

        if let Some(section) = &self.zigbee {
            let vault_enabled = self.vault.as_ref().is_some_and(|v| v.enabled);
            validate_zigbee_section(section, vault_enabled, &mut adapter_names)?;
        }

        if let Some(section) = &self.sonos {
            validate_sonos_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.tplink {
            validate_tplink_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.wled {
            validate_wled_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.lifx {
            validate_lifx_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.appletv {
            validate_appletv_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.cast {
            validate_cast_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.unifi {
            validate_unifi_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.ble {
            validate_ble_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.tv {
            validate_tv_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.tuya {
            validate_tuya_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.frigate {
            validate_frigate_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.solar {
            validate_solar_section(section, self.mqtt.as_ref(), &mut adapter_names)?;
        }

        if let Some(section) = &self.ev {
            validate_ev_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.irrigation {
            validate_irrigation_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.vacuum {
            validate_vacuum_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.ups {
            validate_ups_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.alarm {
            validate_alarm_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.adaptive_lighting {
            validate_adaptive_lighting_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.powercalc {
            validate_powercalc_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.health {
            validate_health_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.scheduler {
            validate_scheduler_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.room_presence {
            validate_room_presence_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.nest {
            validate_nest_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.sonoff {
            validate_sonoff_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.meross {
            validate_meross_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.govee {
            validate_govee_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.wiz {
            validate_wiz_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.bambu {
            validate_bambu_section(section, &mut adapter_names)?;
        }

        if let Some(section) = &self.hvac {
            validate_hvac_section(section, &mut adapter_names)?;
        }

        require_vault_for_secret_handles(self)?;
        require_home_network_cidrs(self)?;

        Ok(())
    }
}

/// Fails closed when an enabled Adapter declares a `secret://` handle but no
/// Vault is configured to resolve it.
///
/// Without a Vault the egress broker falls back to an in-memory store, so the
/// handle resolves to nothing and every authenticated poll fails at runtime
/// with `auth_unavailable`. Refusing the configuration is clearer than an
/// Adapter that silently never works.
fn require_vault_for_secret_handles(config: &DaemonConfig) -> Result<(), ConfigError> {
    let vault_enabled = config.vault.as_ref().is_some_and(|vault| vault.enabled);
    if vault_enabled {
        return Ok(());
    }
    let mut declared: Vec<&'static str> = Vec::new();
    if let Some(section) = config.shelly.as_ref().filter(|section| section.enabled) {
        if section
            .devices
            .iter()
            .any(|device| secret_handle_of(device.secret_handle.as_deref()).is_some())
        {
            declared.push("shelly.devices[].secret_handle");
        }
    }
    if let Some(section) = config.media.as_ref().filter(|section| section.enabled) {
        if secret_handle_of(section.secret_handle.as_deref()).is_some() {
            declared.push("media.secret_handle");
        }
    }
    if let Some(section) = config.calendar.as_ref().filter(|section| section.enabled) {
        if secret_handle_of(section.secret_handle.as_deref()).is_some() {
            declared.push("calendar.secret_handle");
        }
    }
    if let Some(section) = config.camera.as_ref().filter(|section| section.enabled) {
        if section
            .cameras
            .iter()
            .any(|camera| secret_handle_of(camera.secret_handle.as_deref()).is_some())
        {
            declared.push("camera.cameras[].secret_handle");
        }
    }
    if let Some(section) = config.tplink.as_ref().filter(|section| section.enabled) {
        if section
            .devices
            .iter()
            .any(|device| secret_handle_of(device.secret_handle.as_deref()).is_some())
        {
            declared.push("tplink.devices[].secret_handle");
        }
    }
    if let Some(section) = config.http.as_ref().filter(|section| section.enabled) {
        if section
            .webhooks
            .iter()
            .any(|webhook| secret_handle_of(webhook.secret_handle.as_deref()).is_some())
        {
            declared.push("http.webhooks[].secret_handle");
        }
        if section
            .poll_targets
            .iter()
            .any(|target| secret_handle_of(target.secret_handle.as_deref()).is_some())
        {
            declared.push("http.poll_targets[].secret_handle");
        }
    }
    if let Some(section) = config.appletv.as_ref().filter(|section| section.enabled) {
        if section
            .devices
            .iter()
            .any(|device| secret_handle_of(device.secret_handle.as_deref()).is_some())
        {
            declared.push("appletv.devices[].secret_handle");
        }
    }
    if let Some(section) = config.unifi.as_ref().filter(|section| section.enabled) {
        if secret_handle_of(section.secret_handle.as_deref()).is_some() {
            declared.push("unifi.secret_handle");
        }
    }
    if let Some(section) = config.tv.as_ref().filter(|section| section.enabled) {
        if section
            .televisions
            .iter()
            .any(|television| secret_handle_of(television.secret_handle.as_deref()).is_some())
        {
            declared.push("tv.televisions[].secret_handle");
        }
    }
    if let Some(section) = config.tuya.as_ref().filter(|section| section.enabled) {
        if section
            .devices
            .iter()
            .any(|device| secret_handle_of(device.secret_handle.as_deref()).is_some())
        {
            declared.push("tuya.devices[].secret_handle");
        }
    }
    if let Some(section) = config.frigate.as_ref().filter(|section| section.enabled) {
        if section
            .sources
            .iter()
            .any(|source| secret_handle_of(source.secret_handle.as_deref()).is_some())
        {
            declared.push("frigate.sources[].secret_handle");
        }
    }
    if let Some(section) = config.solar.as_ref().filter(|section| section.enabled) {
        if section
            .devices
            .iter()
            .any(|device| secret_handle_of(device.secret_handle.as_deref()).is_some())
        {
            declared.push("solar.devices[].secret_handle");
        }
    }
    if let Some(section) = config.ev.as_ref().filter(|section| section.enabled) {
        if section
            .chargers
            .iter()
            .any(|charger| secret_handle_of(charger.secret_handle.as_deref()).is_some())
        {
            declared.push("ev.chargers[].secret_handle");
        }
    }
    if let Some(section) = config
        .irrigation
        .as_ref()
        .filter(|section| section.enabled)
    {
        if section
            .controllers
            .iter()
            .any(|controller| secret_handle_of(controller.secret_handle.as_deref()).is_some())
        {
            declared.push("irrigation.controllers[].secret_handle");
        }
    }
    if let Some(section) = config.nest.as_ref().filter(|section| section.enabled) {
        if secret_handle_of(Some(&section.secret_handle)).is_some() {
            declared.push("nest.secret_handle");
        }
    }
    if let Some(section) = config.sonoff.as_ref().filter(|section| section.enabled) {
        if section
            .devices
            .iter()
            .any(|device| secret_handle_of(device.secret_handle.as_deref()).is_some())
        {
            declared.push("sonoff.devices[].secret_handle");
        }
    }
    if let Some(section) = config.meross.as_ref().filter(|section| section.enabled) {
        if section
            .devices
            .iter()
            .any(|device| secret_handle_of(device.secret_handle.as_deref()).is_some())
        {
            declared.push("meross.devices[].secret_handle");
        }
    }
    if let Some(section) = config.alarm.as_ref().filter(|section| section.enabled) {
        if section
            .users
            .iter()
            .any(|user| secret_handle_of(user.pin_secret_handle.as_deref()).is_some())
        {
            declared.push("alarm.users[].pin_secret_handle");
        }
    }
    if let Some(section) = config.bambu.as_ref().filter(|section| section.enabled) {
        if section
            .printers
            .iter()
            .any(|printer| secret_handle_of(printer.access_code_handle.as_deref()).is_some())
        {
            declared.push("bambu.printers[].access_code_handle");
        }
    }
    if let Some(section) = config.hvac.as_ref().filter(|section| section.enabled) {
        if section
            .controllers
            .iter()
            .any(|controller| secret_handle_of(controller.secret_handle.as_deref()).is_some())
        {
            declared.push("hvac.controllers[].secret_handle");
        }
    }
    if declared.is_empty() {
        // Every other setting, found by walking the enabled sections: the hub refuses any
        // secret:// value when the vault is off, so check refuses it too.
        return match first_secret_reference(config) {
            Some(field) => Err(ConfigError::Validation(format!(
                "{field} uses a saved secret (secret://...), but the vault is turned off, so \
                 that integration would not start; set enabled = true under [vault] and save \
                 the value with `wrathd vault seal-secret`"
            ))),
            None => Ok(()),
        };
    }
    Err(ConfigError::Validation(format!(
        "{} requires [vault] to be enabled so the secret:// reference can be resolved",
        declared.join(", ")
    )))
}

/// Sections that are the hub's own, not integrations: never walked for integration rules.
const HUB_SECTIONS: &[&str] = &["daemon", "vault", "recorder", "clock", "flows", "backup", "error_logs"];

/// Calls `visit(field, value)` for every value inside the enabled integration sections of
/// `config`, skipping any table with `enabled = false`.
fn walk_enabled(config: &DaemonConfig, visit: &mut dyn FnMut(&str, &toml::Value) -> bool) -> bool {
    fn walk(path: &str, value: &toml::Value, visit: &mut dyn FnMut(&str, &toml::Value) -> bool) -> bool {
        match value {
            toml::Value::Table(table) => {
                if is_disabled_table(table) {
                    return true;
                }
                table
                    .iter()
                    .all(|(key, item)| walk(&format!("{path}.{key}"), item, visit))
            }
            toml::Value::Array(items) => items
                .iter()
                .enumerate()
                .all(|(index, item)| walk(&format!("{path}[{index}]"), item, visit)),
            other => visit(path, other),
        }
    }
    let Ok(toml::Value::Table(root)) = toml::Value::try_from(config) else {
        return true;
    };
    root.iter()
        .filter(|(section, _)| !HUB_SECTIONS.contains(&section.as_str()))
        // A section is off unless it says enabled = true (lists of sections are walked entry
        // by entry by the same rule).
        .filter(|(_, value)| match value {
            toml::Value::Table(table) => {
                matches!(table.get("enabled"), Some(toml::Value::Boolean(true)))
                    || !table.contains_key("enabled")
            }
            _ => true,
        })
        .all(|(section, value)| walk(section, value, visit))
}

/// The first setting in an enabled integration that holds a `secret://` value.
fn first_secret_reference(config: &DaemonConfig) -> Option<String> {
    let mut found = None;
    walk_enabled(config, &mut |field, value| {
        if value.as_str().is_some_and(|text| text.trim().starts_with(SECRET_REFERENCE_PREFIX)) {
            found = Some(field.to_string());
            return false;
        }
        true
    });
    found
}

/// Every `allowed_cidrs` entry in an enabled integration must be a home network range: the
/// hub refuses any other when it starts the integration, so the configuration is refused
/// here, where `wrathd check` sees it.
fn require_home_network_cidrs(config: &DaemonConfig) -> Result<(), ConfigError> {
    let mut problem = None;
    walk_enabled(config, &mut |field, value| {
        let Some(entry) = value.as_str() else { return true };
        let list = field.rsplit_once('[').map_or(field, |(head, _)| head);
        if list.ends_with(".allowed_cidrs") && !is_strictly_local_cidr(entry.trim()) {
            problem = Some(format!(
                "{list} entry '{}' is not a home network address range, so the hub would refuse \
                 to start that integration; use your home network there, such as \
                 192.168.1.0/24, 10.0.0.0/8 or 172.16.0.0/12 (loopback, link-local and fd00::/8 \
                 are allowed too)",
                entry.trim()
            ));
            return false;
        }
        true
    });
    problem.map_or(Ok(()), |message| Err(ConfigError::Validation(message)))
}

/// Fails closed unless `path` is an absolute host path without `..` components.
///
/// A relative path would resolve against whatever working directory the daemon
/// happens to have, so it is refused at configuration time instead.
fn require_absolute_host_path(path: &Path, field: &str) -> Result<(), ConfigError> {
    if path.as_os_str().is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field} must not be empty"
        )));
    }
    let has_parent = path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir));
    if !path.is_absolute() || has_parent {
        return Err(ConfigError::Validation(format!(
            "{field} must be an absolute path without '..' components"
        )));
    }
    Ok(())
}

/// Returns the trimmed secret handle, treating an empty string as unset.
fn secret_handle_of(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|handle| !handle.is_empty())
}

/// Path roots an Adapter may never claim as its `owned_prefix`.
const RESERVED_PATH_ROOTS: [&str; 4] = ["/system", "/adapters", "/principals", "/agents"];

/// Requires an owned prefix that is neither the root nor inside a reserved tree.
fn require_owned_prefix_outside_reserved(value: &str, field: &str) -> Result<(), ConfigError> {
    require_path_prefix(value, field)?;
    let trimmed = value.trim();
    if trimmed == "/" {
        return Err(ConfigError::Validation(format!("{field} must not be '/'")));
    }
    for root in RESERVED_PATH_ROOTS {
        if trimmed == root || trimmed.starts_with(&format!("{root}/")) {
            return Err(ConfigError::Validation(format!(
                "{field} must not lie under {root}"
            )));
        }
    }
    Ok(())
}

/// Principal segments of the built-in Adapters the daemon starts itself.
///
/// An operator-chosen Adapter name becomes the principal `/adapters/<name>`, so
/// it must never collide with one of these: a collision either aborts the boot
/// or, worse, takes over a principal another Adapter relies on — including
/// `/adapters/setup`, which is deliberately exempt from the `setup.flow.step@1`
/// Receive Deny (S1-21).
const RESERVED_ADAPTER_NAMES: &[&str] = &[
    "state",
    "config",
    "http-daemon",
    "http-server",
    "http-webhook",
    "http-poller",
    "insteon-plm",
    "vault",
    "recorder",
    "recorder-query",
    "clock",
    "sun",
    "weather",
    "flow",
    "flows",
    "discovery",
    "setup",
    "http",
    "wrath-daemon",
    "ha-bridge",
    "hue",
    "lutron",
    "insteon",
    "homekit",
    "homekit-controller",
    "wrath-adapter-homekit-controller",
    "mqtt",
    "esphome",
    "zwave",
    "matter",
    "aladdin",
    "notify",
    "presence",
    "energy",
    "federation-hub",
    "federation-edge",
    "media-proxy",
    "wrath-adapter-config",
    "wrath-adapter-backup",
    "wrath-adapter-diagnostics",
    "wrath-adapter-camera",
    "wrath-adapter-voice-satellite",
    "wrath-adapter-voice-stt",
    "wrath-adapter-voice-intent",
    "wrath-adapter-voice-tts",
];

/// Requires an operator-chosen Adapter name that is a single path segment, is
/// not reserved by a built-in Adapter, and is unique across every section.
fn require_adapter_name(
    name: &str,
    field: &str,
    seen: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let trimmed = name.trim();
    require_non_empty(trimmed, field)?;
    if trimmed.contains('/') {
        return Err(ConfigError::Validation(format!(
            "{field} must be a single path segment"
        )));
    }
    if trimmed.len() > 128 {
        return Err(ConfigError::Validation(format!(
            "{field} must be at most 128 bytes"
        )));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(ConfigError::Validation(format!(
            "{field} must not be a relative path segment"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(ConfigError::Validation(format!(
            "{field} must contain only [A-Za-z0-9._-]"
        )));
    }
    if RESERVED_ADAPTER_NAMES.contains(&trimmed) {
        return Err(ConfigError::Validation(format!(
            "{field} must not reuse the principal of a built-in Adapter ('{trimmed}')"
        )));
    }
    if !seen.insert(trimmed.to_string()) {
        return Err(ConfigError::Validation(format!(
            "{field} duplicates another Adapter name"
        )));
    }
    Ok(())
}

/// Returns `true` when `candidate` is `other` or an ancestor directory of it.
fn path_contains(candidate: &Path, other: &Path) -> bool {
    other.starts_with(candidate)
}

/// Requires an `http`/`https` URL with no embedded credentials and no query string.
fn require_endpoint_url(value: &str, field: &str) -> Result<(), ConfigError> {
    require_non_empty(value, field)?;
    require_url_hygiene(Some(value), field)?;
    let trimmed = value.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(ConfigError::Validation(format!(
            "{field} must use the http or https scheme"
        )));
    }
    // Parse it here so a malformed authority (a bad port, an unclosed bracket)
    // is refused at configuration time instead of aborting the boot later.
    url::Url::parse(trimmed)
        .map_err(|err| ConfigError::Validation(format!("{field} is not a valid URL: {err}")))?;
    Ok(())
}

/// Requires a path that is an absolute Path in the Wrath tree.
///
/// [`require_path_prefix`] only checks the leading `/`; this additionally parses
/// the value with `wrath_core`, so a path the bus would refuse is caught while
/// the configuration is still being validated.
fn require_wrath_path(value: &str, field: &str) -> Result<(), ConfigError> {
    require_path_prefix(value, field)?;
    wrath_core::Path::new(value.trim())
        .map_err(|err| ConfigError::Validation(format!("{field} is not a valid Path: {err}")))?;
    Ok(())
}

/// Requires exactly one of `allowed_hosts` / `allowed_cidrs`, and refuses a
/// plaintext `http://` endpoint that is not restricted to strictly local CIDRs.
fn require_egress_allowlist(
    field_prefix: &str,
    url: &str,
    allowed_hosts: &[String],
    allowed_cidrs: &[String],
) -> Result<(), ConfigError> {
    if allowed_hosts.is_empty() == allowed_cidrs.is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field_prefix} must set exactly one of allowed_hosts or allowed_cidrs"
        )));
    }
    for cidr in allowed_cidrs {
        if !is_strictly_local_cidr(cidr) {
            return Err(ConfigError::Validation(format!(
                "{field_prefix}.allowed_cidrs entry '{cidr}' is not a strictly local CIDR: only loopback, RFC 1918, link-local and IPv6 ULA ranges are allowed"
            )));
        }
    }
    for host in allowed_hosts {
        let trimmed = host.trim();
        require_non_empty(trimmed, &format!("{field_prefix}.allowed_hosts[]"))?;
        let wildcard = trimmed.strip_prefix("*.");
        if trimmed.contains('*')
            && wildcard.is_none_or(|rest| rest.is_empty() || rest.contains('*'))
        {
            return Err(ConfigError::Validation(format!(
                "{field_prefix}.allowed_hosts may only use a leading '*.' subdomain wildcard; any other wildcard would widen egress to the whole internet"
            )));
        }
    }
    if url.trim().starts_with("http://") && allowed_cidrs.is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field_prefix} uses a plaintext http:// endpoint, so it must restrict egress with allowed_cidrs"
        )));
    }
    Ok(())
}

/// Requires a strictly local egress allowlist for a speech endpoint.
///
/// Room audio and transcripts are the most private data on the bus, so a speech
/// server may only be reached over a strictly local CIDR: a public host
/// allowlist would let captured audio leave the house.
fn require_local_only_egress(
    field_prefix: &str,
    allowed_hosts: &[String],
    allowed_cidrs: &[String],
) -> Result<(), ConfigError> {
    if !allowed_hosts.is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field_prefix}.allowed_hosts must not be set: a speech endpoint may only be reached over strictly local CIDRs"
        )));
    }
    if allowed_cidrs.is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field_prefix}.allowed_cidrs must not be empty"
        )));
    }
    for cidr in allowed_cidrs {
        if !is_strictly_local_cidr(cidr) {
            return Err(ConfigError::Validation(format!(
                "{field_prefix}.allowed_cidrs entry '{cidr}' is not a strictly local CIDR"
            )));
        }
    }
    Ok(())
}

/// Requires a schema identifier of the form `name@major`.
fn require_schema_name(value: &str, field: &str) -> Result<(), ConfigError> {
    require_non_empty(value, field)?;
    wrath_core::SchemaName::parse(value.trim()).map_err(|err| {
        ConfigError::Validation(format!("{field} is not a valid schema name: {err}"))
    })?;
    Ok(())
}

/// Requires `value` to be one of `allowed`, naming the field on failure.
fn require_one_of(value: &str, allowed: &[&str], field: &str) -> Result<(), ConfigError> {
    require_non_empty(value, field)?;
    if allowed.contains(&value.trim()) {
        return Ok(());
    }
    Err(ConfigError::Validation(format!(
        "{field} must be one of {}",
        allowed.join(", ")
    )))
}

fn validate_config_adapter_section(
    section: &ConfigAdapterSection,
    data_dir: &Path,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    if let Some(root) = section.root.as_ref() {
        require_absolute_host_path(root, "config.root")?;
        if root == data_dir {
            return Err(ConfigError::Validation(
                "config.root must be a dedicated directory, not daemon.data_dir itself".to_string(),
            ));
        }
        if path_contains(root, data_dir) {
            return Err(ConfigError::Validation(
                "config.root must not be an ancestor of daemon.data_dir".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates the backup Adapter against the file layout it actually archives.
///
/// The backup Adapter collects a fixed set of names relative to its source root
/// (`state.db`, `vault.bin`, `homekit-pairings.json`, `config` and optionally
/// `recorder.db`), and refuses to create an archive when a mandatory entry is
/// missing. The daemon lets every one of those live elsewhere, so this check
/// fails closed at configuration time instead of letting an operator enable
/// backups that can never be created.
fn validate_backup_section(
    config: &DaemonConfig,
    section: &BackupSection,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    let data_dir = config.daemon.data_dir.as_path();
    require_absolute_host_path(data_dir, "daemon.data_dir")?;
    require_wrath_path(&section.owned_prefix, "backup.owned_prefix")?;
    require_non_empty(&section.key_id, "backup.key_id")?;
    wrath_adapter_backup::adapter::validate_key_id(section.key_id.trim()).map_err(|err| {
        ConfigError::Validation(format!("backup.key_id is not a valid key id: {err}"))
    })?;
    let passphrase = section.passphrase.as_deref().ok_or_else(|| {
        ConfigError::Validation(
            "backup.passphrase must be set via ${ENV_VAR} when the backup Adapter is enabled"
                .to_string(),
        )
    })?;
    wrath_adapter_backup::validate_passphrase(passphrase.as_bytes())
        .map_err(|err| ConfigError::Validation(format!("backup.passphrase is too weak: {err}")))?;
    if section.retention_keep == 0 {
        return Err(ConfigError::Validation(
            "backup.retention_keep must be greater than zero".to_string(),
        ));
    }

    // The source root must hold every mandatory bundle entry under the exact name
    // the backup Adapter looks for.
    let expected_state_db = data_dir.join("state.db");
    if config.daemon.state_db != expected_state_db {
        return Err(ConfigError::Validation(
            "backup requires daemon.state_db to be <data_dir>/state.db so archives contain the durable state"
                .to_string(),
        ));
    }
    let vault = config.vault.as_ref().filter(|vault| vault.enabled).ok_or_else(|| {
        ConfigError::Validation(
            "backup requires [vault] to be enabled: an archive without <data_dir>/vault.bin is refused"
                .to_string(),
        )
    })?;
    if vault.path != data_dir.join("vault.bin") {
        return Err(ConfigError::Validation(
            "backup requires vault.path to be <data_dir>/vault.bin".to_string(),
        ));
    }
    if section.include_recorder {
        let recorder = config
            .recorder
            .as_ref()
            .filter(|recorder| recorder.enabled)
            .ok_or_else(|| {
                ConfigError::Validation(
                    "backup.include_recorder requires [recorder] to be enabled".to_string(),
                )
            })?;
        match recorder.db_path.as_ref() {
            Some(path) if path != &data_dir.join("recorder.db") => {
                return Err(ConfigError::Validation(
                    "backup.include_recorder requires recorder.db_path to be <data_dir>/recorder.db"
                        .to_string(),
                ));
            }
            _ => {}
        }
    }
    if let Some(config_section) = config.config.as_ref().filter(|section| section.enabled) {
        if let Some(root) = config_section.root.as_ref() {
            if root != &data_dir.join("config") {
                return Err(ConfigError::Validation(
                    "backup requires config.root to be <data_dir>/config so the configuration tree is archived"
                        .to_string(),
                ));
            }
        }
    }
    let config_root = config
        .config
        .as_ref()
        .filter(|section| section.enabled)
        .and_then(|section| section.root.clone())
        .unwrap_or_else(|| data_dir.join("config"));

    if let Some(homekit) = config.homekit.as_ref().filter(|section| section.enabled) {
        if homekit.pairing_store_path != data_dir.join("homekit-pairings.json") {
            return Err(ConfigError::Validation(
                "backup requires homekit.pairing_store_path to be <data_dir>/homekit-pairings.json so the pairings are archived"
                    .to_string(),
            ));
        }
    }

    if let Some(archive_dir) = section.archive_dir.as_ref() {
        require_absolute_host_path(archive_dir, "backup.archive_dir")?;
        if archive_dir == data_dir {
            return Err(ConfigError::Validation(
                "backup.archive_dir must not be daemon.data_dir itself".to_string(),
            ));
        }
        if path_contains(archive_dir, data_dir) {
            return Err(ConfigError::Validation(
                "backup.archive_dir must not be an ancestor of daemon.data_dir".to_string(),
            ));
        }
        if path_contains(&config_root, archive_dir) {
            return Err(ConfigError::Validation(
                "backup.archive_dir must not lie inside the configuration tree".to_string(),
            ));
        }
    }
    let store_root = section
        .archive_dir
        .clone()
        .unwrap_or_else(|| data_dir.join("backups"));
    for (index, root) in section.restore_roots.iter().enumerate() {
        let field = format!("backup.restore_roots[{index}]");
        require_absolute_host_path(root, &field)?;
        if path_contains(data_dir, root) {
            return Err(ConfigError::Validation(format!(
                "{field} must not lie inside daemon.data_dir: a restore target may never be inside the live data directory"
            )));
        }
        if path_contains(&store_root, root) {
            return Err(ConfigError::Validation(format!(
                "{field} must not lie inside the backup archive directory"
            )));
        }
        if path_contains(root, data_dir) || path_contains(root, &store_root) {
            return Err(ConfigError::Validation(format!(
                "{field} must not be an ancestor of daemon.data_dir or the backup archive directory"
            )));
        }
    }
    Ok(())
}

fn validate_diagnostics_section(section: &DiagnosticsSection) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_wrath_path(&section.owned_prefix, "diagnostics.owned_prefix")?;
    if section.owned_prefix.trim() == "/" {
        return Err(ConfigError::Validation(
            "diagnostics.owned_prefix must not be '/'".to_string(),
        ));
    }
    if section.stale_after_ms == 0 {
        return Err(ConfigError::Validation(
            "diagnostics.stale_after_ms must be greater than zero".to_string(),
        ));
    }
    if section.offline_after_ms <= section.stale_after_ms {
        return Err(ConfigError::Validation(
            "diagnostics.offline_after_ms must be greater than diagnostics.stale_after_ms"
                .to_string(),
        ));
    }
    if section.expected_interval_ms == Some(0) {
        return Err(ConfigError::Validation(
            "diagnostics.expected_interval_ms must be greater than zero when set".to_string(),
        ));
    }
    if !(1..=65_536).contains(&section.max_tracked) {
        return Err(ConfigError::Validation(
            "diagnostics.max_tracked must be in 1..=65536".to_string(),
        ));
    }
    if !(100..=60_000).contains(&section.evaluate_interval_ms) {
        return Err(ConfigError::Validation(
            "diagnostics.evaluate_interval_ms must be in 100..=60000".to_string(),
        ));
    }
    if section.system_health_every_ticks == 0 {
        return Err(ConfigError::Validation(
            "diagnostics.system_health_every_ticks must be greater than zero".to_string(),
        ));
    }
    if !(1..=16_777_216).contains(&section.max_bundle_bytes) {
        return Err(ConfigError::Validation(
            "diagnostics.max_bundle_bytes must be in 1..=16777216".to_string(),
        ));
    }
    if !(1..=4_096).contains(&section.offline_expiry_multiple) {
        return Err(ConfigError::Validation(
            "diagnostics.offline_expiry_multiple must be in 1..=4096".to_string(),
        ));
    }
    Ok(())
}

fn validate_helpers_section(
    section: &HelpersSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.adapter_name, "helpers.adapter_name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "helpers.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "helpers.owned_prefix")?;
    let prefix = section.owned_prefix.trim();
    if !(1..=3_888_000).contains(&section.max_clock_skew_secs) {
        return Err(ConfigError::Validation(
            "helpers.max_clock_skew_secs must be in 1..=3888000".to_string(),
        ));
    }

    let mut paths: HashSet<String> = HashSet::new();
    let mut claim = |path: &str, field: &str| -> Result<(), ConfigError> {
        require_wrath_path(path, field)?;
        if !path.trim().starts_with(&format!("{prefix}/")) {
            return Err(ConfigError::Validation(format!(
                "{field} must lie strictly under helpers.owned_prefix"
            )));
        }
        if !paths.insert(path.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field} duplicates another helper path"
            )));
        }
        Ok(())
    };

    for (index, helper) in section.input_booleans.iter().enumerate() {
        let field = format!("helpers.input_booleans[{index}]");
        claim(&helper.path, &format!("{field}.path"))?;
        require_non_empty(&helper.name, &format!("{field}.name"))?;
    }
    for (index, helper) in section.input_numbers.iter().enumerate() {
        let field = format!("helpers.input_numbers[{index}]");
        claim(&helper.path, &format!("{field}.path"))?;
        require_non_empty(&helper.name, &format!("{field}.name"))?;
        for (name, value) in [
            ("min", helper.min),
            ("max", helper.max),
            ("step", helper.step),
            ("initial", helper.initial),
        ] {
            if !value.is_finite() {
                return Err(ConfigError::Validation(format!(
                    "{field}.{name} must be a finite value"
                )));
            }
        }
        if helper.step <= 0.0 {
            return Err(ConfigError::Validation(format!(
                "{field}.step must be greater than zero"
            )));
        }
        if helper.min > helper.max {
            return Err(ConfigError::Validation(format!(
                "{field}.min must not be greater than {field}.max"
            )));
        }
    }
    for (index, helper) in section.input_selects.iter().enumerate() {
        let field = format!("helpers.input_selects[{index}]");
        claim(&helper.path, &format!("{field}.path"))?;
        require_non_empty(&helper.name, &format!("{field}.name"))?;
        if helper.options.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{field}.options must not be empty"
            )));
        }
    }
    for (index, helper) in section.counters.iter().enumerate() {
        let field = format!("helpers.counters[{index}]");
        claim(&helper.path, &format!("{field}.path"))?;
        require_non_empty(&helper.name, &format!("{field}.name"))?;
        if helper.step <= 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.step must be greater than zero"
            )));
        }
    }
    for (index, helper) in section.timers.iter().enumerate() {
        let field = format!("helpers.timers[{index}]");
        claim(&helper.path, &format!("{field}.path"))?;
        require_non_empty(&helper.name, &format!("{field}.name"))?;
        if !helper.duration_secs.is_finite() || helper.duration_secs <= 0.0 {
            return Err(ConfigError::Validation(format!(
                "{field}.duration_secs must be a finite value greater than zero"
            )));
        }
    }
    for (index, helper) in section.groups.iter().enumerate() {
        let field = format!("helpers.groups[{index}]");
        claim(&helper.path, &format!("{field}.path"))?;
        require_non_empty(&helper.name, &format!("{field}.name"))?;
        require_one_of(
            &helper.kind,
            &["light", "switch", "binary_sensor"],
            &format!("{field}.kind"),
        )?;
        if helper.members.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{field}.members must not be empty"
            )));
        }
        for (member_index, member) in helper.members.iter().enumerate() {
            let member_field = format!("{field}.members[{member_index}]");
            require_wrath_path(&member.path, &format!("{member_field}.path"))?;
            require_schema_name(
                &member.state_schema,
                &format!("{member_field}.state_schema"),
            )?;
            if let Some(level_schema) = member.level_schema.as_deref() {
                require_schema_name(level_schema, &format!("{member_field}.level_schema"))?;
            }
        }
    }
    for (index, helper) in section.utility_meters.iter().enumerate() {
        let field = format!("helpers.utility_meters[{index}]");
        claim(&helper.path, &format!("{field}.path"))?;
        require_non_empty(&helper.name, &format!("{field}.name"))?;
        require_wrath_path(&helper.source_path, &format!("{field}.source_path"))?;
        require_one_of(
            &helper.source,
            &["energy_kwh", "power_watts", "energy", "power"],
            &format!("{field}.source"),
        )?;
        require_one_of(
            &helper.cycle,
            &["daily", "weekly", "monthly"],
            &format!("{field}.cycle"),
        )?;
    }
    for (index, helper) in section.aggregates.iter().enumerate() {
        let field = format!("helpers.aggregates[{index}]");
        claim(&helper.path, &format!("{field}.path"))?;
        require_non_empty(&helper.name, &format!("{field}.name"))?;
        if helper.sources.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{field}.sources must not be empty"
            )));
        }
        for (source_index, source) in helper.sources.iter().enumerate() {
            let source_field = format!("{field}.sources[{source_index}]");
            require_wrath_path(&source.path, &format!("{source_field}.path"))?;
            require_schema_name(&source.schema, &format!("{source_field}.schema"))?;
            require_non_empty(&source.field, &format!("{source_field}.field"))?;
        }
    }

    if section.proxies.len() > wrath_adapter_helpers::config::MAX_HELPERS_PER_KIND {
        return Err(ConfigError::Validation(format!(
            "helpers.proxies must declare at most {} proxies",
            wrath_adapter_helpers::config::MAX_HELPERS_PER_KIND
        )));
    }
    for (index, proxy) in section.proxies.iter().enumerate() {
        let field = format!("helpers.proxies[{index}]");
        claim(&proxy.path, &format!("{field}.path"))?;
        proxy
            .to_proxy_config()
            .parse()
            .map_err(|err| ConfigError::Validation(format!("{field}: {err}")))?;
    }

    if paths.is_empty() {
        return Err(ConfigError::Validation(
            "helpers must declare at least one helper when the Adapter is enabled".to_string(),
        ));
    }
    crate::helpers_check::check_helpers(section)?;
    if !section.proxies.is_empty() {
        validate_helpers_proxy_cycles(section)?;
    }
    Ok(())
}

/// Checks the cross-helper dependency graph via `wrath-adapter-helpers` so any cycle involving
/// proxies (directly or through groups, aggregates or utility meters) is caught during both
/// `wrathd check` and startup.
fn validate_helpers_proxy_cycles(section: &HelpersSection) -> Result<(), ConfigError> {
    use wrath_adapter_helpers::aggregate_sensor::{AggregateSensorConfig, AggregateSource};
    use wrath_adapter_helpers::counter::CounterConfig;
    use wrath_adapter_helpers::groups::{GroupConfig, GroupKind, GroupMember};
    use wrath_adapter_helpers::input_boolean::InputBooleanConfig;
    use wrath_adapter_helpers::input_number::InputNumberConfig;
    use wrath_adapter_helpers::input_select::InputSelectConfig;
    use wrath_adapter_helpers::schemas::MeterCycle;
    use wrath_adapter_helpers::timer::TimerConfig;
    use wrath_adapter_helpers::utility_meter::{MeterSource, UtilityMeterConfig};
    use wrath_adapter_helpers::HelpersConfig;
    use wrath_core::SchemaName;

    let mut cfg = HelpersConfig::new(section.owned_prefix.trim())
        .with_adapter_name(section.adapter_name.trim())
        .with_max_clock_skew_secs(section.max_clock_skew_secs);

    for helper in &section.input_booleans {
        cfg = cfg.with_input_boolean(InputBooleanConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.initial,
        ));
    }
    for helper in &section.input_numbers {
        cfg = cfg.with_input_number(InputNumberConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.min,
            helper.max,
            helper.step,
            helper.initial,
        ));
    }
    for helper in &section.input_selects {
        cfg = cfg.with_input_select(InputSelectConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.options.clone(),
        ));
    }
    for helper in &section.counters {
        cfg = cfg.with_counter(CounterConfig::new(helper.path.trim(), helper.name.trim()));
    }
    for helper in &section.timers {
        cfg = cfg.with_timer(TimerConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.duration_secs,
        ));
    }
    for helper in &section.groups {
        let kind = match helper.kind.trim() {
            "light" => GroupKind::Light,
            "binary_sensor" => GroupKind::BinarySensor,
            _ => GroupKind::Switch,
        };
        let members: Vec<GroupMember> = helper
            .members
            .iter()
            .filter_map(|member| {
                SchemaName::parse(member.state_schema.trim())
                    .ok()
                    .map(|schema| GroupMember::new(member.path.trim(), schema))
            })
            .collect();
        cfg = cfg.with_group(GroupConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            kind,
            members,
        ));
    }
    for helper in &section.utility_meters {
        let source = match helper.source.trim() {
            "power_watts" => MeterSource::PowerWatts,
            "energy" => MeterSource::Energy,
            "power" => MeterSource::Power,
            _ => MeterSource::EnergyKwh,
        };
        let cycle = match helper.cycle.trim() {
            "weekly" => MeterCycle::Weekly,
            "monthly" => MeterCycle::Monthly,
            _ => MeterCycle::Daily,
        };
        cfg = cfg.with_utility_meter(UtilityMeterConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            helper.source_path.trim(),
            source,
            cycle,
        ));
    }
    for helper in &section.aggregates {
        let sources: Vec<AggregateSource> = helper
            .sources
            .iter()
            .filter_map(|source| {
                SchemaName::parse(source.schema.trim())
                    .ok()
                    .map(|schema| {
                        AggregateSource::new(source.path.trim(), schema, source.field.trim())
                    })
            })
            .collect();
        cfg = cfg.with_aggregate_sensor(AggregateSensorConfig::new(
            helper.path.trim(),
            helper.name.trim(),
            sources,
        ));
    }
    for proxy in &section.proxies {
        cfg = cfg.with_proxy(proxy.to_proxy_config());
    }

    wrath_adapter_helpers::config::validate_dependency_graph(&cfg)
        .map_err(|err| ConfigError::Validation(format!("helpers.proxies: {err}")))
}

fn validate_shelly_section(
    section: &ShellySection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, device) in section.devices.iter().enumerate() {
        let field = format!("shelly.devices[{index}]");
        require_flat_secret_handle(
            device.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        require_url_hygiene(
            Some(device.device_base_url.as_str()),
            &format!("{field}.device_base_url"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&device.name, &format!("{field}.name"), adapter_names)?;
        require_one_of(
            &device.family,
            &["switch", "light", "cover"],
            &format!("{field}.family"),
        )?;
        require_endpoint_url(&device.device_base_url, &format!("{field}.device_base_url"))?;
        require_owned_prefix_outside_reserved(
            &device.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&device.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(device.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another Shelly device prefix"
            )));
        }
        if secret_handle_of(device.secret_handle.as_deref()).is_some()
            && device.device_base_url.trim().starts_with("http://")
        {
            return Err(ConfigError::Validation(format!(
                "{field}.secret_handle must not be combined with a plaintext http:// device origin"
            )));
        }
        if device.allowed_cidrs.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{field}.allowed_cidrs must not be empty: a Shelly device is only reachable on a strictly local network"
            )));
        }
        for cidr in &device.allowed_cidrs {
            if !is_strictly_local_cidr(cidr) {
                return Err(ConfigError::Validation(format!(
                    "{field}.allowed_cidrs entry '{cidr}' is not a strictly local CIDR"
                )));
            }
        }
        if device.request_timeout_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.request_timeout_secs must be greater than zero"
            )));
        }
        require_glob(&device.clock_glob, &format!("{field}.clock_glob"))?;
        for channel in &device.initial_channels {
            if *channel > wrath_adapter_shelly::MAX_CHANNEL_INDEX {
                return Err(ConfigError::Validation(format!(
                    "{field}.initial_channels entry {channel} exceeds the maximum channel index"
                )));
            }
        }
    }
    if section.enabled && section.devices.is_empty() {
        return Err(ConfigError::Validation(
            "shelly.devices must not be empty when the Shelly Adapter is enabled".to_string(),
        ));
    }
    if section.devices.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "shelly.devices must declare at most {MAX_DECLARED_DEVICES} devices"
        )));
    }
    Ok(())
}

fn validate_media_section(
    section: &MediaSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    // Secret handles and URL hygiene are checked even when the Adapter is
    // disabled: a literal credential must never be able to sit in the file.
    require_flat_secret_handle(section.secret_handle.as_deref(), "media.secret_handle")?;
    require_url_hygiene(Some(section.base_url.as_str()), "media.base_url")?;
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "media.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "media.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "media.owned_prefix")?;
    require_endpoint_url(&section.base_url, "media.base_url")?;
    if secret_handle_of(section.secret_handle.as_deref()).is_some()
        && section.base_url.trim().starts_with("http://")
    {
        return Err(ConfigError::Validation(
            "media.secret_handle must not be combined with a plaintext http:// media origin"
                .to_string(),
        ));
    }
    require_egress_allowlist(
        "media",
        &section.base_url,
        &section.allowed_hosts,
        &section.allowed_cidrs,
    )?;
    if !(1..=3_600).contains(&section.snapshot_period_secs) {
        return Err(ConfigError::Validation(
            "media.snapshot_period_secs must be in 1..=3600".to_string(),
        ));
    }
    if section.initial_players.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "media.initial_players must declare at most {MAX_DECLARED_DEVICES} players"
        )));
    }
    for player in &section.initial_players {
        require_non_empty(player, "media.initial_players[]")?;
    }
    Ok(())
}

/// Requires a non-empty list of strictly local CIDRs.
///
/// Every one of these Adapters reaches a device on the house network only, so a
/// configuration that names no CIDR, or one that is not strictly local, is
/// refused rather than silently given a wider egress than the operator asked for.
fn require_strictly_local_cidrs(field: &str, cidrs: &[String]) -> Result<(), ConfigError> {
    if cidrs.is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field} must not be empty: this Adapter is only reachable on a strictly local network"
        )));
    }
    for cidr in cidrs {
        if !is_strictly_local_cidr(cidr) {
            return Err(ConfigError::Validation(format!(
                "{field} entry '{cidr}' is not a strictly local CIDR"
            )));
        }
    }
    Ok(())
}

/// Requires a `host:port` socket address whose IP is strictly local.
fn require_local_socket_addr(value: &str, field: &str) -> Result<(), ConfigError> {
    let addr: SocketAddr = value.trim().parse().map_err(|err| {
        ConfigError::Validation(format!("{field} must be a host:port socket address: {err}"))
    })?;
    let cidr = if addr.ip().is_ipv4() {
        format!("{}/32", addr.ip())
    } else {
        format!("{}/128", addr.ip())
    };
    if !is_strictly_local_cidr(&cidr) {
        return Err(ConfigError::Validation(format!(
            "{field} must be a strictly local address"
        )));
    }
    Ok(())
}

/// Returns `true` when `ip` is strictly a loopback or home-network address (excluding the
/// cloud metadata address `169.254.169.254`).
pub(crate) fn is_strictly_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4 == std::net::Ipv4Addr::new(169, 254, 169, 254) {
                return false;
            }
            is_strictly_local_cidr(&format!("{v4}/32"))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_strictly_local_ip(std::net::IpAddr::V4(mapped));
            }
            is_strictly_local_cidr(&format!("{v6}/128"))
        }
    }
}

fn validate_zigbee_section(
    section: &ZigbeeSection,
    vault_enabled: bool,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "zigbee.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "zigbee.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "zigbee.owned_prefix")?;
    match section.mode {
        ZigbeeMode::Z2m => {
            require_non_empty(&section.topic_prefix, "zigbee.topic_prefix")?;
            require_non_empty(&section.host, "zigbee.host")?;
            require_non_empty(&section.client_id, "zigbee.client_id")?;
            if section.password.is_some()
                && section
                    .username
                    .as_deref()
                    .is_none_or(|username| username.trim().is_empty())
            {
                return Err(ConfigError::Validation(
                    "zigbee.username must be set when zigbee.password is configured".to_string(),
                ));
            }
            if section.port == 0 {
                return Err(ConfigError::Validation(
                    "zigbee.port must be greater than zero".to_string(),
                ));
            }
            if section.publish_timeout_secs == 0 {
                return Err(ConfigError::Validation(
                    "zigbee.publish_timeout_secs must be greater than zero".to_string(),
                ));
            }
            require_strictly_local_cidrs("zigbee.allowed_cidrs", &section.allowed_cidrs)?;

            let mut friendly_names: HashSet<String> = HashSet::new();
            for (index, device) in section.declared_devices.iter().enumerate() {
                let field = format!("zigbee.declared_devices[{index}]");
                require_non_empty(&device.friendly_name, &format!("{field}.friendly_name"))?;
                if !friendly_names.insert(device.friendly_name.trim().to_string()) {
                    return Err(ConfigError::Validation(format!(
                        "{field}.friendly_name duplicates another declared Zigbee device"
                    )));
                }
                if device.capabilities.is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "{field}.capabilities must not be empty"
                    )));
                }
                for capability in &device.capabilities {
                    if wrath_adapter_zigbee::ZigbeeCapability::from_key_segment(capability.trim())
                        .is_none()
                    {
                        return Err(ConfigError::Validation(format!(
                            "{field}.capabilities entry '{capability}' is not a Zigbee capability key segment"
                        )));
                    }
                }
            }
            if section.declared_devices.len() > MAX_DECLARED_DEVICES {
                return Err(ConfigError::Validation(format!(
                    "zigbee.declared_devices must declare at most {MAX_DECLARED_DEVICES} devices"
                )));
            }
        }
        ZigbeeMode::Native => {
            if !vault_enabled {
                return Err(ConfigError::Validation(
                    "zigbee.mode is set to native, which needs the vault to store \
                     Zigbee keys, but the vault is turned off; set enabled = true \
                     under [vault], or set mode = \"z2m\" under [zigbee]"
                        .to_string(),
                ));
            }
            let stream_addr = section.stream_addr.ok_or_else(|| {
                ConfigError::Validation(
                    "zigbee.stream_addr must be set when zigbee.mode is native \
                     (for example \"127.0.0.1:6638\")"
                        .to_string(),
                )
            })?;
            if stream_addr.port() == 0 {
                return Err(ConfigError::Validation(
                    "zigbee.stream_addr port must be greater than zero".to_string(),
                ));
            }
            if !is_strictly_local_ip(stream_addr.ip()) {
                return Err(ConfigError::Validation(format!(
                    "zigbee.stream_addr '{stream_addr}' is not a home network address, so the hub \
                     would refuse to connect to it; use a loopback or home network address such \
                     as 127.0.0.1:6638 or 192.168.1.50:6638"
                )));
            }
        }
    }
    Ok(())
}

fn validate_sonos_section(
    section: &SonosSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "sonos.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "sonos.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "sonos.owned_prefix")?;
    section
        .callback_bind
        .trim()
        .parse::<SocketAddr>()
        .map_err(|err| {
            ConfigError::Validation(format!(
                "sonos.callback_bind must be a host:port socket address: {err}"
            ))
        })?;
    require_non_empty(&section.callback_host, "sonos.callback_host")?;
    wrath_adapter_sonos::validate_host(section.callback_host.trim()).map_err(|err| {
        ConfigError::Validation(format!(
            "sonos.callback_host must be a local address the speakers can reach: {err}"
        ))
    })?;
    if section.poll_interval_secs == 0 {
        return Err(ConfigError::Validation(
            "sonos.poll_interval_secs must be greater than zero".to_string(),
        ));
    }
    if section.request_timeout_secs == 0 {
        return Err(ConfigError::Validation(
            "sonos.request_timeout_secs must be greater than zero".to_string(),
        ));
    }
    require_strictly_local_cidrs("sonos.allowed_cidrs", &section.allowed_cidrs)?;
    for host in &section.allowed_uri_hosts {
        require_non_empty(host, "sonos.allowed_uri_hosts[]")?;
    }

    if section.speakers.is_empty() {
        return Err(ConfigError::Validation(
            "sonos.speakers must not be empty when the Sonos Adapter is enabled".to_string(),
        ));
    }
    if section.speakers.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "sonos.speakers must declare at most {MAX_DECLARED_DEVICES} speakers"
        )));
    }
    let mut speaker_ids: HashSet<String> = HashSet::new();
    for (index, speaker) in section.speakers.iter().enumerate() {
        let field = format!("sonos.speakers[{index}]");
        wrath_adapter_sonos::validate_speaker_id(speaker.id.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.id is not a usable speaker id: {err}"))
        })?;
        if !speaker_ids.insert(speaker.id.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.id duplicates another declared speaker"
            )));
        }
        wrath_adapter_sonos::validate_host(speaker.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local address: {err}"))
        })?;
        wrath_adapter_sonos::validate_port(speaker.port)
            .map_err(|err| ConfigError::Validation(format!("{field}.port is not usable: {err}")))?;
    }
    Ok(())
}

fn validate_tplink_section(
    section: &TplinkSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, device) in section.devices.iter().enumerate() {
        let field = format!("tplink.devices[{index}]");
        require_flat_secret_handle(
            device.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&device.name, &format!("{field}.name"), adapter_names)?;
        require_one_of(
            &device.transport,
            &["kasa", "klap"],
            &format!("{field}.transport"),
        )?;
        require_non_empty(&device.host, &format!("{field}.host"))?;
        require_owned_prefix_outside_reserved(
            &device.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&device.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(device.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another TP-Link device prefix"
            )));
        }
        if let Some(family) = device.family.as_deref() {
            require_one_of(
                family,
                &["plug", "outlet", "dimmer", "bulb"],
                &format!("{field}.family"),
            )?;
        }
        if let Some(unit) = device.power_unit.as_deref() {
            require_one_of(
                unit,
                &["milliwatts", "watts"],
                &format!("{field}.power_unit"),
            )?;
        }
        if device.poll_interval_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.poll_interval_secs must be greater than zero"
            )));
        }
        if device.request_timeout_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.request_timeout_secs must be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &device.allowed_cidrs)?;
    }
    if section.enabled && section.devices.is_empty() {
        return Err(ConfigError::Validation(
            "tplink.devices must not be empty when the TP-Link Adapter is enabled".to_string(),
        ));
    }
    if section.devices.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "tplink.devices must declare at most {MAX_DECLARED_DEVICES} devices"
        )));
    }
    Ok(())
}

fn validate_wled_section(
    section: &WledSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, device) in section.devices.iter().enumerate() {
        let field = format!("wled.devices[{index}]");
        require_url_hygiene(
            Some(device.device_base_url.as_str()),
            &format!("{field}.device_base_url"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&device.name, &format!("{field}.name"), adapter_names)?;
        require_endpoint_url(&device.device_base_url, &format!("{field}.device_base_url"))?;
        require_owned_prefix_outside_reserved(
            &device.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&device.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(device.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another WLED device prefix"
            )));
        }
        if device.poll_interval_secs == 0
            || device.request_timeout_secs == 0
            || device.connect_timeout_secs == 0
        {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs, request_timeout_secs and connect_timeout_secs must all be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &device.allowed_cidrs)?;
        for segment in &device.initial_segments {
            if *segment > wrath_adapter_wled::MAX_SEGMENT_INDEX {
                return Err(ConfigError::Validation(format!(
                    "{field}.initial_segments entry {segment} exceeds the maximum segment index"
                )));
            }
        }
    }
    if section.enabled && section.devices.is_empty() {
        return Err(ConfigError::Validation(
            "wled.devices must not be empty when the WLED Adapter is enabled".to_string(),
        ));
    }
    if section.devices.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "wled.devices must declare at most {MAX_DECLARED_DEVICES} devices"
        )));
    }
    Ok(())
}

fn validate_lifx_section(
    section: &LifxSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "lifx.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "lifx.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "lifx.owned_prefix")?;
    for (field, value) in [
        ("lifx.bind_addr", section.bind_addr.as_str()),
        ("lifx.broadcast_addr", section.broadcast_addr.as_str()),
    ] {
        value.trim().parse::<SocketAddr>().map_err(|err| {
            ConfigError::Validation(format!("{field} must be a host:port socket address: {err}"))
        })?;
    }
    for target in &section.static_targets {
        require_local_socket_addr(target, "lifx.static_targets[]")?;
    }
    if section.transition_ms == 0 {
        return Err(ConfigError::Validation(
            "lifx.transition_ms must be greater than zero".to_string(),
        ));
    }
    if section.discovery_interval_secs == 0
        || section.poll_interval_secs == 0
        || section.request_timeout_ms == 0
        || section.discovery_wait_secs == 0
    {
        return Err(ConfigError::Validation(
            "lifx discovery_interval_secs, poll_interval_secs, request_timeout_ms and discovery_wait_secs must all be greater than zero".to_string(),
        ));
    }
    if section.max_retries > wrath_adapter_lifx::MAX_RETRY_LIMIT {
        return Err(ConfigError::Validation(format!(
            "lifx.max_retries must not exceed {}",
            wrath_adapter_lifx::MAX_RETRY_LIMIT
        )));
    }
    require_strictly_local_cidrs("lifx.allowed_cidrs", &section.allowed_cidrs)?;
    Ok(())
}

fn validate_appletv_section(
    section: &AppleTvSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut device_ids: HashSet<String> = HashSet::new();
    for (index, device) in section.devices.iter().enumerate() {
        let field = format!("appletv.devices[{index}]");
        require_flat_secret_handle(
            device.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        wrath_adapter_appletv::validate_device_id(device.id.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.id is not a usable device id: {err}"))
        })?;
        if !device_ids.insert(device.id.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.id duplicates another declared Apple TV"
            )));
        }
        wrath_adapter_appletv::validate_host(device.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local address: {err}"))
        })?;
        for (port, name) in [
            (device.airplay_port, "airplay_port"),
            (device.companion_port, "companion_port"),
        ] {
            wrath_adapter_appletv::validate_port(port).map_err(|err| {
                ConfigError::Validation(format!("{field}.{name} is not usable: {err}"))
            })?;
        }
    }
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "appletv.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "appletv.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "appletv.owned_prefix")?;
    require_non_empty(&section.session_id, "appletv.session_id")?;
    if section.devices.is_empty() {
        return Err(ConfigError::Validation(
            "appletv.devices must not be empty when the Apple TV Adapter is enabled".to_string(),
        ));
    }
    if section.devices.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "appletv.devices must declare at most {MAX_DECLARED_DEVICES} devices"
        )));
    }
    if section.poll_interval_secs == 0
        || section.request_timeout_secs == 0
        || section.companion_read_window_ms == 0
    {
        return Err(ConfigError::Validation(
            "appletv poll_interval_secs, request_timeout_secs and companion_read_window_ms must all be greater than zero".to_string(),
        ));
    }
    require_strictly_local_cidrs("appletv.allowed_cidrs", &section.allowed_cidrs)?;
    Ok(())
}

fn validate_cast_section(
    section: &CastSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "cast.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "cast.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "cast.owned_prefix")?;
    require_non_empty(&section.sender_id, "cast.sender_id")?;
    if section.receivers.is_empty() {
        return Err(ConfigError::Validation(
            "cast.receivers must not be empty when the Cast Adapter is enabled".to_string(),
        ));
    }
    if section.receivers.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "cast.receivers must declare at most {MAX_DECLARED_DEVICES} receivers"
        )));
    }
    let mut receiver_ids: HashSet<String> = HashSet::new();
    for (index, receiver) in section.receivers.iter().enumerate() {
        let field = format!("cast.receivers[{index}]");
        wrath_adapter_cast::validate_device_id(receiver.id.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.id is not a usable device id: {err}"))
        })?;
        if !receiver_ids.insert(receiver.id.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.id duplicates another declared receiver"
            )));
        }
        wrath_adapter_cast::validate_host(receiver.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local address: {err}"))
        })?;
        wrath_adapter_cast::validate_port(receiver.port)
            .map_err(|err| ConfigError::Validation(format!("{field}.port is not usable: {err}")))?;
        // The pure endpoint validator refuses a plaintext connection anywhere but loopback, so
        // the configuration says so here rather than aborting the boot at Adapter build time.
        if receiver.plaintext && !wrath_adapter_cast::is_loopback_host(receiver.host.trim()) {
            return Err(ConfigError::Validation(format!(
                "{field}.plaintext is only accepted for a loopback host"
            )));
        }
    }
    for host in &section.allowed_uri_hosts {
        require_non_empty(host, "cast.allowed_uri_hosts[]")?;
    }
    if section.heartbeat_interval_ms == 0
        || section.connect_timeout_secs == 0
        || section.initial_backoff_ms == 0
        || section.max_backoff_secs == 0
    {
        return Err(ConfigError::Validation(
            "cast heartbeat_interval_ms, connect_timeout_secs, initial_backoff_ms and max_backoff_secs must all be greater than zero".to_string(),
        ));
    }
    require_strictly_local_cidrs("cast.allowed_cidrs", &section.allowed_cidrs)?;
    Ok(())
}

fn validate_unifi_section(
    section: &UnifiSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    require_flat_secret_handle(section.secret_handle.as_deref(), "unifi.secret_handle")?;
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "unifi.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "unifi.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "unifi.owned_prefix")?;
    if !wrath_adapter_unifi::is_permitted_console_host(section.console_host.trim()) {
        return Err(ConfigError::Validation(
            "unifi.console_host must be a local address literal or a .local name".to_string(),
        ));
    }
    if section.console_port == 0 {
        return Err(ConfigError::Validation(
            "unifi.console_port must be greater than zero".to_string(),
        ));
    }
    if !wrath_adapter_unifi::is_valid_site(section.site.trim()) {
        return Err(ConfigError::Validation(
            "unifi.site must be 1 to 64 characters of [A-Za-z0-9_-]".to_string(),
        ));
    }
    if section.integration_api
        && (section.legacy_network_api || section.auth_kind.trim() != "api_key")
    {
        return Err(ConfigError::Validation(
            "unifi.integration_api requires a UniFi OS console. Set legacy_network_api = false \
             and auth_kind = \"api_key\"."
                .to_string(),
        ));
    }
    require_one_of(
        &section.auth_kind,
        &["api_key", "session_cookie", "bearer"],
        "unifi.auth_kind",
    )?;
    // The Adapter cannot be built without a credential, so a missing handle is refused here
    // rather than aborting the boot.
    if secret_handle_of(section.secret_handle.as_deref()).is_none() {
        return Err(ConfigError::Validation(
            "unifi.secret_handle must be set when the UniFi Adapter is enabled".to_string(),
        ));
    }
    if !section.network && !section.protect {
        return Err(ConfigError::Validation(
            "unifi must enable at least one of network or protect".to_string(),
        ));
    }
    if section.tracked_clients.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "unifi.tracked_clients must declare at most {MAX_DECLARED_DEVICES} clients"
        )));
    }
    let mut persons: HashSet<String> = HashSet::new();
    for (index, client) in section.tracked_clients.iter().enumerate() {
        let field = format!("unifi.tracked_clients[{index}]");
        require_non_empty(&client.mac, &format!("{field}.mac"))?;
        require_non_empty(&client.person, &format!("{field}.person"))?;
        if client.person.contains('/') {
            return Err(ConfigError::Validation(format!(
                "{field}.person must be a single path segment"
            )));
        }
        if !persons.insert(client.person.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.person duplicates another tracked client"
            )));
        }
    }
    if section.poll_interval_secs == 0
        || section.request_timeout_secs == 0
        || section.connect_timeout_secs == 0
        || section.startup_wait_secs == 0
    {
        return Err(ConfigError::Validation(
            "unifi poll_interval_secs, request_timeout_secs, connect_timeout_secs and startup_wait_secs must all be greater than zero".to_string(),
        ));
    }
    if section.max_response_bytes == 0 {
        return Err(ConfigError::Validation(
            "unifi.max_response_bytes must be greater than zero".to_string(),
        ));
    }
    require_strictly_local_cidrs("unifi.allowed_cidrs", &section.allowed_cidrs)?;
    Ok(())
}

fn validate_ble_section(
    section: &BleSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "ble.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "ble.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "ble.owned_prefix")?;
    if let Some(glob) = section.bus_source_glob.as_deref() {
        require_glob(glob, "ble.bus_source_glob")?;
    }
    for spec in &section.hardware_capabilities {
        require_non_empty(spec, "ble.hardware_capabilities[]")?;
    }
    Ok(())
}

fn validate_tv_section(
    section: &TvSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut tv_ids: HashSet<String> = HashSet::new();
    for (index, television) in section.televisions.iter().enumerate() {
        let field = format!("tv.televisions[{index}]");
        require_flat_secret_handle(
            television.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        require_flat_secret_handle(
            television.tls_secret_handle.as_deref(),
            &format!("{field}.tls_secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        let dialect = wrath_adapter_tv::TvDialect::from_word(television.dialect.trim())
            .ok_or_else(|| {
                ConfigError::Validation(format!(
                    "{field}.dialect must be one of webos, tizen, bravia, roku, vidaa"
                ))
            })?;
        wrath_adapter_tv::validate_tv_id(television.id.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.id is not a usable television id: {err}"))
        })?;
        if !tv_ids.insert(television.id.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.id duplicates another declared television"
            )));
        }
        wrath_adapter_tv::validate_host(television.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local address: {err}"))
        })?;
        // Port `0` means "the dialect's default port", which the shell applies.
        if television.port != 0 {
            wrath_adapter_tv::validate_port(television.port).map_err(|err| {
                ConfigError::Validation(format!("{field}.port is not usable: {err}"))
            })?;
        }
        // A dialect with no TLS port cannot be reached over `wss://`, so asking for one would
        // only fail at Adapter build time.
        if television.secure && dialect.secure_port().is_none() {
            return Err(ConfigError::Validation(format!(
                "{field}.secure is not available for the {} dialect",
                dialect.as_str()
            )));
        }
        if let Some(mac) = television.mac.as_deref() {
            wrath_adapter_tv::parse_mac(mac).map_err(|err| {
                ConfigError::Validation(format!("{field}.mac is not a usable MAC address: {err}"))
            })?;
        }
        if dialect == wrath_adapter_tv::TvDialect::Vidaa
            && television.secure
            && television.tls_secret_handle.is_none()
        {
            return Err(ConfigError::Validation(format!(
                "{field}.secure needs {field}.tls_secret_handle, the vault secret holding this television's certificate"
            )));
        }
        if television.tls_secret_handle.is_some()
            && (dialect != wrath_adapter_tv::TvDialect::Vidaa || !television.secure)
        {
            return Err(ConfigError::Validation(format!(
                "{field}.tls_secret_handle is only used by a secure vidaa television"
            )));
        }
    }
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "tv.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "tv.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "tv.owned_prefix")?;
    if section.televisions.is_empty() {
        return Err(ConfigError::Validation(
            "tv.televisions must not be empty when the TV Adapter is enabled".to_string(),
        ));
    }
    if section.televisions.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "tv.televisions must declare at most {MAX_DECLARED_DEVICES} televisions"
        )));
    }
    if section.poll_interval_secs == 0 || section.request_timeout_secs == 0 {
        return Err(ConfigError::Validation(
            "tv poll_interval_secs and request_timeout_secs must both be greater than zero"
                .to_string(),
        ));
    }
    wrath_adapter_tv::validate_wol_destination(section.broadcast_host.trim()).map_err(|err| {
        ConfigError::Validation(format!(
            "tv.broadcast_host is not a local destination: {err}"
        ))
    })?;
    wrath_adapter_tv::validate_port(section.broadcast_port).map_err(|err| {
        ConfigError::Validation(format!("tv.broadcast_port is not usable: {err}"))
    })?;
    require_strictly_local_cidrs("tv.allowed_cidrs", &section.allowed_cidrs)?;
    Ok(())
}

fn validate_calendar_section(
    section: &CalendarSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    require_flat_secret_handle(section.secret_handle.as_deref(), "calendar.secret_handle")?;
    require_url_hygiene(Some(section.api_base_url.as_str()), "calendar.api_base_url")?;
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "calendar.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "calendar.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "calendar.owned_prefix")?;
    require_endpoint_url(&section.api_base_url, "calendar.api_base_url")?;
    if secret_handle_of(section.secret_handle.as_deref()).is_some()
        && section.api_base_url.trim().starts_with("http://")
    {
        return Err(ConfigError::Validation(
            "calendar.secret_handle must not be combined with a plaintext http:// feed origin"
                .to_string(),
        ));
    }
    require_egress_allowlist(
        "calendar",
        &section.api_base_url,
        &section.allowed_hosts,
        &section.allowed_cidrs,
    )?;
    require_non_empty(&section.feed_path, "calendar.feed_path")?;
    if !section.feed_path.trim().starts_with('/') {
        return Err(ConfigError::Validation(
            "calendar.feed_path must be an absolute path starting with '/'".to_string(),
        ));
    }
    if section.feed_path.contains('?') || section.feed_path.contains('#') {
        return Err(ConfigError::Validation(
            "calendar.feed_path must not carry a query string or fragment".to_string(),
        ));
    }
    require_glob(&section.clock_glob, "calendar.clock_glob")?;
    if !(1..=60).contains(&section.request_timeout_secs) {
        return Err(ConfigError::Validation(
            "calendar.request_timeout_secs must be in 1..=60".to_string(),
        ));
    }
    Ok(())
}

fn validate_camera_section(
    section: &CameraSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut paths: HashSet<&str> = HashSet::new();
    let mut source_ids: HashSet<&str> = HashSet::new();
    let mut unnamed: Option<usize> = None;
    for (index, camera) in section.cameras.iter().enumerate() {
        let field = format!("camera.cameras[{index}]");
        require_secret_handle(
            camera.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        require_url_hygiene(
            Some(camera.proxy_base.as_str()),
            &format!("{field}.proxy_base"),
        )?;
        require_url_hygiene(
            Some(camera.device_service_url.as_str()),
            &format!("{field}.device_service_url"),
        )?;
        require_url_hygiene(
            camera.stream_bridge_url.as_deref(),
            &format!("{field}.stream_bridge_url"),
        )?;
        if !section.enabled {
            continue;
        }
        // Each camera runs as its own Adapter, so each needs its own principal.
        match camera.name.as_deref() {
            Some(name) => require_adapter_name(name, &format!("{field}.name"), adapter_names)?,
            None => {
                if let Some(first) = unnamed {
                    return Err(ConfigError::Validation(format!(
                        "{field}.name must be set: camera.cameras[{first}] already has no name, and each camera needs its own, like name = \"camera-porch\""
                    )));
                }
                unnamed = Some(index);
            }
        }
        require_wrath_path(&camera.path, &format!("{field}.path"))?;
        let segments = camera
            .path
            .trim()
            .split('/')
            .filter(|segment| !segment.is_empty())
            .count();
        if !(MIN_CAMERA_PATH_SEGMENTS..=MAX_CAMERA_PATH_SEGMENTS).contains(&segments) {
            return Err(ConfigError::Validation(format!(
                "{field}.path must have between {MIN_CAMERA_PATH_SEGMENTS} and {MAX_CAMERA_PATH_SEGMENTS} segments"
            )));
        }
        if !paths.insert(camera.path.trim()) {
            return Err(ConfigError::Validation(format!(
                "{field}.path duplicates another camera path"
            )));
        }
        require_non_empty(&camera.source_id, &format!("{field}.source_id"))?;
        if !camera
            .source_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            || camera.source_id.len() > 64
        {
            return Err(ConfigError::Validation(format!(
                "{field}.source_id must be at most 64 characters of [A-Za-z0-9_-]"
            )));
        }
        if !source_ids.insert(camera.source_id.trim()) {
            return Err(ConfigError::Validation(format!(
                "{field}.source_id duplicates another camera source id"
            )));
        }
        require_endpoint_url(&camera.proxy_base, &format!("{field}.proxy_base"))?;
        require_loopback_url(&camera.proxy_base, &format!("{field}.proxy_base"))?;
        require_endpoint_url(
            &camera.device_service_url,
            &format!("{field}.device_service_url"),
        )?;
        if let Some(bridge) = camera.stream_bridge_url.as_deref() {
            require_endpoint_url(bridge, &format!("{field}.stream_bridge_url"))?;
            // The bridge turns RTSP into HTTP for the media proxy, so it must be a
            // local process: a remote bridge would carry camera credentials off-box.
            require_loopback_url(bridge, &format!("{field}.stream_bridge_url"))?;
        }
        match (
            camera
                .username
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty()),
            camera
                .password
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty()),
        ) {
            (Some(_), None) => {
                return Err(ConfigError::Validation(format!(
                    "{field}.password must be set via ${{ENV_VAR}} when {field}.username is configured"
                )));
            }
            (None, Some(_)) => {
                return Err(ConfigError::Validation(format!(
                    "{field}.username must be set when {field}.password is configured"
                )));
            }
            (Some(_), Some(_)) => {
                if secret_handle_of(camera.secret_handle.as_deref()).is_none() {
                    return Err(ConfigError::Validation(format!(
                        "{field}.secret_handle must be a secret:// reference declaring the direct local camera credential"
                    )));
                }
                if camera.device_service_url.trim().starts_with("http://") {
                    return Err(ConfigError::Validation(format!(
                        "{field}.device_service_url must use https when a credential is configured"
                    )));
                }
            }
            (None, None) => {}
        }
        if !(50..=60_000).contains(&camera.poll_interval_ms) {
            return Err(ConfigError::Validation(format!(
                "{field}.poll_interval_ms must be in 50..=60000"
            )));
        }
        if !(1..=120).contains(&camera.startup_timeout_secs) {
            return Err(ConfigError::Validation(format!(
                "{field}.startup_timeout_secs must be in 1..=120"
            )));
        }
        if !(5..=300).contains(&camera.offer_ttl_secs) {
            return Err(ConfigError::Validation(format!(
                "{field}.offer_ttl_secs must be in 5..=300"
            )));
        }
        if !(1..=1_024).contains(&camera.max_offers) {
            return Err(ConfigError::Validation(format!(
                "{field}.max_offers must be in 1..=1024"
            )));
        }
        if !(1..=1_024).contains(&camera.max_offers_per_principal)
            || camera.max_offers_per_principal * 2 > camera.max_offers
        {
            return Err(ConfigError::Validation(format!(
                "{field}.max_offers_per_principal must be in 1..=1024 and at most half of {field}.max_offers"
            )));
        }
        if camera.allowed_cidrs.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{field}.allowed_cidrs must not be empty"
            )));
        }
        for cidr in &camera.allowed_cidrs {
            if !is_strictly_local_cidr(cidr) {
                return Err(ConfigError::Validation(format!(
                    "{field}.allowed_cidrs entry '{cidr}' is not a strictly local CIDR"
                )));
            }
        }
    }
    if section.enabled && section.cameras.is_empty() {
        return Err(ConfigError::Validation(
            "camera.cameras must not be empty when the camera Adapter is enabled".to_string(),
        ));
    }
    Ok(())
}

/// Requires a URL whose host is loopback (`localhost`, `127.0.0.0/8` or `::1`).
fn require_loopback_url(value: &str, field: &str) -> Result<(), ConfigError> {
    let trimmed = value.trim();
    let authority = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest)
        .split(['/', '#', '?'])
        .next()
        .unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']').map(|(host, _)| host))
        .unwrap_or_else(|| host.split(':').next().unwrap_or_default());
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|addr| addr.is_loopback());
    if !is_loopback {
        return Err(ConfigError::Validation(format!(
            "{field} must point at a loopback host"
        )));
    }
    Ok(())
}

fn validate_voice_section(section: &VoiceSection) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    if section.satellites.len() != 1 {
        return Err(ConfigError::Validation(
            "voice.satellites must declare exactly one satellite: the speech stages share that satellite's in-process audio clip store"
                .to_string(),
        ));
    }
    for (index, satellite) in section.satellites.iter().enumerate() {
        let field = format!("voice.satellites[{index}]");
        require_wrath_path(&satellite.path, &format!("{field}.path"))?;
        require_non_empty(&satellite.room, &format!("{field}.room"))?;
        if satellite.room.trim().len() > 64
            || !satellite
                .room
                .trim()
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
        {
            return Err(ConfigError::Validation(format!(
                "{field}.room must be at most 64 characters of [a-z0-9_-]"
            )));
        }
        require_non_empty(&satellite.wake_word, &format!("{field}.wake_word"))?;
        if !(5..=300).contains(&satellite.clip_ttl_secs) {
            return Err(ConfigError::Validation(format!(
                "{field}.clip_ttl_secs must be in 5..=300"
            )));
        }
        if !(1..=32).contains(&satellite.max_clips) {
            return Err(ConfigError::Validation(format!(
                "{field}.max_clips must be in 1..=32"
            )));
        }
        if !(1..=16 * 1024 * 1024).contains(&satellite.max_clip_bytes) {
            return Err(ConfigError::Validation(format!(
                "{field}.max_clip_bytes must be in 1..=16777216"
            )));
        }
        if satellite.min_wake_interval_ms > 60_000 {
            return Err(ConfigError::Validation(format!(
                "{field}.min_wake_interval_ms must be at most 60000"
            )));
        }
    }

    let stt = section.stt.as_ref().ok_or_else(|| {
        ConfigError::Validation(
            "voice.stt must be configured when the voice pipeline is enabled".to_string(),
        )
    })?;
    require_wrath_path(&stt.owned_prefix, "voice.stt.owned_prefix")?;
    require_glob(&stt.subscribe_glob, "voice.stt.subscribe_glob")?;
    require_endpoint_url(&stt.endpoint, "voice.stt.endpoint")?;
    require_local_only_egress("voice.stt", &stt.allowed_hosts, &stt.allowed_cidrs)?;
    if !(1..=120).contains(&stt.timeout_secs) {
        return Err(ConfigError::Validation(
            "voice.stt.timeout_secs must be in 1..=120".to_string(),
        ));
    }

    let intent = section.intent.as_ref().ok_or_else(|| {
        ConfigError::Validation(
            "voice.intent must be configured when the voice pipeline is enabled".to_string(),
        )
    })?;
    require_wrath_path(&intent.owned_prefix, "voice.intent.owned_prefix")?;
    require_glob(&intent.subscribe_glob, "voice.intent.subscribe_glob")?;
    require_glob(&intent.emit_glob, "voice.intent.emit_glob")?;
    require_one_of(
        &intent.critical_policy,
        &["refuse", "ask"],
        "voice.intent.critical_policy",
    )?;
    if !(1..=60_000).contains(&intent.request_deadline_ms) {
        return Err(ConfigError::Validation(
            "voice.intent.request_deadline_ms must be in 1..=60000".to_string(),
        ));
    }
    if intent.targets.is_empty() {
        return Err(ConfigError::Validation(
            "voice.intent.targets must not be empty when the voice pipeline is enabled".to_string(),
        ));
    }
    let mut target_paths: HashSet<&str> = HashSet::new();
    for (index, target) in intent.targets.iter().enumerate() {
        let field = format!("voice.intent.targets[{index}]");
        require_wrath_path(&target.path, &format!("{field}.path"))?;
        if !target_paths.insert(target.path.trim()) {
            return Err(ConfigError::Validation(format!(
                "{field}.path duplicates another intent target"
            )));
        }
        require_one_of(
            &target.kind,
            &["switch", "brightness", "cover", "lock", "state"],
            &format!("{field}.kind"),
        )?;
        require_schema_name(&target.request_schema, &format!("{field}.request_schema"))?;
        require_one_of(
            &target.safety,
            &["standard", "critical"],
            &format!("{field}.safety"),
        )?;
        if target.aliases.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{field}.aliases must not be empty"
            )));
        }
        for alias in &target.aliases {
            require_non_empty(alias, &format!("{field}.aliases[]"))?;
        }
    }

    let tts = section.tts.as_ref().ok_or_else(|| {
        ConfigError::Validation(
            "voice.tts must be configured when the voice pipeline is enabled".to_string(),
        )
    })?;
    require_wrath_path(&tts.owned_prefix, "voice.tts.owned_prefix")?;
    require_glob(&tts.subscribe_glob, "voice.tts.subscribe_glob")?;
    require_glob(&tts.emit_glob, "voice.tts.emit_glob")?;
    require_endpoint_url(&tts.endpoint, "voice.tts.endpoint")?;
    require_local_only_egress("voice.tts", &tts.allowed_hosts, &tts.allowed_cidrs)?;
    if !(1..=120).contains(&tts.timeout_secs) {
        return Err(ConfigError::Validation(
            "voice.tts.timeout_secs must be in 1..=120".to_string(),
        ));
    }
    if !(1..=32).contains(&tts.max_clips) {
        return Err(ConfigError::Validation(
            "voice.tts.max_clips must be in 1..=32".to_string(),
        ));
    }
    if !(1..=16 * 1024 * 1024).contains(&tts.max_clip_bytes) {
        return Err(ConfigError::Validation(
            "voice.tts.max_clip_bytes must be in 1..=16777216".to_string(),
        ));
    }
    if let Some(voice) = tts.voice.as_deref() {
        require_non_empty(voice, "voice.tts.voice")?;
        if voice.len() > 64
            || !voice
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return Err(ConfigError::Validation(
                "voice.tts.voice must be at most 64 characters of [A-Za-z0-9_.-]".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates the unified HTTP Adapter section.
///
/// Secret handles and URL hygiene are checked even when the Adapter is disabled: a
/// literal credential (or one smuggled into a URL) must never be able to sit in the
/// file and reach a log line via `Debug`. When the Adapter is enabled every webhook
/// must carry an HMAC secret, because an unauthenticated webhook would let any local
/// process inject `ExternalUntrusted` Events onto the bus.
fn validate_http_section(
    http: &HttpSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    // Secret handles are checked even when the Adapter is disabled: a literal
    // credential (or one smuggled into a URL) must never be able to sit in the
    // file and reach a log line via `Debug`.
    for (index, webhook) in http.webhooks.iter().enumerate() {
        require_secret_handle(
            webhook.secret_handle.as_deref(),
            &format!("http.webhooks[{index}].secret_handle"),
        )?;
    }
    for (index, target) in http.poll_targets.iter().enumerate() {
        require_secret_handle(
            target.secret_handle.as_deref(),
            &format!("http.poll_targets[{index}].secret_handle"),
        )?;
        require_url_hygiene(
            Some(target.url.as_str()),
            &format!("http.poll_targets[{index}].url"),
        )?;
    }

    if http.enabled {
        require_adapter_name(&http.name, "http.name", adapter_names)?;
        require_path_prefix(&http.owned_prefix, "http.owned_prefix")?;
        if !http.clock_glob.starts_with('/') {
            return Err(ConfigError::Validation(
                "http.clock_glob must be an absolute Path glob starting with '/'".to_string(),
            ));
        }
        if http.max_webhook_body_bytes == 0 {
            return Err(ConfigError::Validation(
                "http.max_webhook_body_bytes must be greater than zero".to_string(),
            ));
        }
        if http.webhooks.is_empty() && http.poll_targets.is_empty() {
            return Err(ConfigError::Validation(
                "http must configure at least one webhook or poll target when enabled".to_string(),
            ));
        }
        for cidr in &http.allowed_cidrs {
            if !is_strictly_local_cidr(cidr) {
                return Err(ConfigError::Validation(format!(
                    "http.allowed_cidrs entry '{cidr}' is not a strictly local CIDR: only loopback, RFC 1918, link-local and IPv6 ULA ranges are allowed"
                )));
            }
        }

        let mut seen_routes: HashSet<&str> = HashSet::new();
        for (index, webhook) in http.webhooks.iter().enumerate() {
            let field = format!("http.webhooks[{index}]");
            require_non_empty(&webhook.route_id, &format!("{field}.route_id"))?;
            require_path_prefix(&webhook.thing_path, &format!("{field}.thing_path"))?;
            require_mapping(&webhook.mapping, &format!("{field}.mapping"))?;
            if webhook.secret.is_none() {
                return Err(ConfigError::Validation(format!(
                    "{field}.secret is required: an unauthenticated webhook would let any \
                     local process inject ExternalUntrusted Events"
                )));
            }
            if !seen_routes.insert(webhook.route_id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "{field}.route_id duplicates another webhook route"
                )));
            }
        }

        let mut seen_targets: HashSet<&str> = HashSet::new();
        for (index, target) in http.poll_targets.iter().enumerate() {
            let field = format!("http.poll_targets[{index}]");
            require_non_empty(&target.name, &format!("{field}.name"))?;
            require_endpoint_url(&target.url, &format!("{field}.url"))?;
            require_path_prefix(&target.thing_path, &format!("{field}.thing_path"))?;
            require_mapping(&target.mapping, &format!("{field}.mapping"))?;
            if target.every_n_ticks == 0 {
                return Err(ConfigError::Validation(format!(
                    "{field}.every_n_ticks must be greater than zero"
                )));
            }
            if target.timeout_ms == 0 {
                return Err(ConfigError::Validation(format!(
                    "{field}.timeout_ms must be greater than zero"
                )));
            }
            if target.max_response_bytes == 0 {
                return Err(ConfigError::Validation(format!(
                    "{field}.max_response_bytes must be greater than zero"
                )));
            }
            if !seen_targets.insert(target.name.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "{field}.name duplicates another poll target"
                )));
            }
        }
    }

    Ok(())
}

/// Requires a versioned schema name and at least one mapping rule.
fn require_mapping(mapping: &HttpMappingSection, field: &str) -> Result<(), ConfigError> {
    require_non_empty(&mapping.schema, &format!("{field}.schema"))?;
    if !mapping.schema.contains('@') {
        return Err(ConfigError::Validation(format!(
            "{field}.schema must be a versioned 'name@major' schema"
        )));
    }
    Ok(())
}

/// Validates one HomeKit controller (accessory-mode) section, whether it came from
/// the legacy single `[homekit_controller]` table or from `[[homekit_controllers]]`.
fn validate_homekit_controller_section(
    controller: &HomeKitControllerSection,
    field: &str,
) -> Result<(), ConfigError> {
    if !controller.enabled {
        return Ok(());
    }
    if controller.target.is_none() {
        return Err(ConfigError::Validation(format!(
            "{field}.target must be set when the Adapter is enabled"
        )));
    }
    require_non_empty(
        &controller.accessory_label,
        &format!("{field}.accessory_label"),
    )?;
    require_non_empty(&controller.controller_id, &format!("{field}.controller_id"))?;
    if controller.pairing_store_path.as_os_str().is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field}.pairing_store_path must not be empty"
        )));
    }
    require_path_prefix(&controller.owned_prefix, &format!("{field}.owned_prefix"))?;
    if let Some(code) = &controller.setup_code {
        if !code.trim().is_empty() && !is_vault_handle(code) {
            validate_homekit_setup_code(code)?;
        }
    }
    Ok(())
}

/// Name of the first enabled section that can write to, or actuate, the house.
///
/// [`DaemonConfig::validate`] refuses any of these under
/// [`SafetyProfile::SideBySideReadonly`]. Passive / read-only / onboarding
/// sections (`vault`, `recorder`, `clock`, `sun`, `weather`, `discovery`,
/// `setup`, `presence`, `energy`, `notify`, `diagnostics`, `calendar`, `http`,
/// `unifi`, `ble`, `frigate`, `solar`, `ups`, `powercalc`, `health`,
/// `room_presence`, and `ha_bridge` with `read_only = true`) are deliberately absent from
/// this list.
pub(crate) fn first_write_adapter_section(config: &DaemonConfig) -> Option<&'static str> {
    let hub_enabled = config
        .federation
        .as_ref()
        .and_then(|federation| federation.hub.as_ref())
        .is_some_and(|hub| hub.enabled);
    let edge_enabled = config
        .federation
        .as_ref()
        .and_then(|federation| federation.edge.as_ref())
        .is_some_and(|edge| edge.enabled);

    let candidates: [(&'static str, bool); 42] = [
        ("flows", config.flows.enabled),
        ("hue", config.hue.as_ref().is_some_and(|s| s.enabled)),
        ("lutron", config.lutron.as_ref().is_some_and(|s| s.enabled)),
        (
            "insteon",
            config.insteon.as_ref().is_some_and(|s| s.enabled),
        ),
        (
            "homekit",
            config.homekit.as_ref().is_some_and(|s| s.enabled),
        ),
        (
            "homekit_controller",
            config
                .homekit_controller
                .as_ref()
                .is_some_and(|s| s.enabled)
                || config
                    .homekit_controllers
                    .iter()
                    .any(|section| section.enabled),
        ),
        ("mqtt", config.mqtt.as_ref().is_some_and(|s| s.enabled)),
        (
            "esphome",
            config.esphome.as_ref().is_some_and(|s| s.enabled),
        ),
        ("zwave", config.zwave.as_ref().is_some_and(|s| s.enabled)),
        ("matter", config.matter.as_ref().is_some_and(|s| s.enabled)),
        (
            "aladdin",
            config.aladdin.as_ref().is_some_and(|s| s.enabled),
        ),
        ("federation.hub", hub_enabled),
        ("federation.edge", edge_enabled),
        ("config", config.config.as_ref().is_some_and(|s| s.enabled)),
        ("backup", config.backup.as_ref().is_some_and(|s| s.enabled)),
        (
            "helpers",
            config.helpers.as_ref().is_some_and(|s| s.enabled),
        ),
        ("shelly", config.shelly.as_ref().is_some_and(|s| s.enabled)),
        ("media", config.media.as_ref().is_some_and(|s| s.enabled)),
        ("camera", config.camera.as_ref().is_some_and(|s| s.enabled)),
        ("voice", config.voice.as_ref().is_some_and(|s| s.enabled)),
        ("zigbee", config.zigbee.as_ref().is_some_and(|s| s.enabled)),
        ("sonos", config.sonos.as_ref().is_some_and(|s| s.enabled)),
        ("tplink", config.tplink.as_ref().is_some_and(|s| s.enabled)),
        ("wled", config.wled.as_ref().is_some_and(|s| s.enabled)),
        ("lifx", config.lifx.as_ref().is_some_and(|s| s.enabled)),
        (
            "appletv",
            config.appletv.as_ref().is_some_and(|s| s.enabled),
        ),
        ("cast", config.cast.as_ref().is_some_and(|s| s.enabled)),
        ("tv", config.tv.as_ref().is_some_and(|s| s.enabled)),
        ("tuya", config.tuya.as_ref().is_some_and(|s| s.enabled)),
        ("ev", config.ev.as_ref().is_some_and(|s| s.enabled)),
        (
            "irrigation",
            config.irrigation.as_ref().is_some_and(|s| s.enabled),
        ),
        ("vacuum", config.vacuum.as_ref().is_some_and(|s| s.enabled)),
        ("alarm", config.alarm.as_ref().is_some_and(|s| s.enabled)),
        (
            "adaptive_lighting",
            config.adaptive_lighting.as_ref().is_some_and(|s| s.enabled),
        ),
        (
            "scheduler",
            config.scheduler.as_ref().is_some_and(|s| s.enabled),
        ),
        ("nest", config.nest.as_ref().is_some_and(|s| s.enabled)),
        ("sonoff", config.sonoff.as_ref().is_some_and(|s| s.enabled)),
        ("meross", config.meross.as_ref().is_some_and(|s| s.enabled)),
        ("govee", config.govee.as_ref().is_some_and(|s| s.enabled)),
        ("wiz", config.wiz.as_ref().is_some_and(|s| s.enabled)),
        ("bambu", config.bambu.as_ref().is_some_and(|s| s.enabled)),
        ("hvac", config.hvac.as_ref().is_some_and(|s| s.enabled)),
    ];

    candidates
        .iter()
        .find(|(_, enabled)| *enabled)
        .map(|(section, _)| *section)
}

/// Binding roles the energy Adapter understands.
const ENERGY_BINDING_ROLES: &[&str] = &[
    "grid_import",
    "grid_export",
    "grid_net",
    "solar",
    "battery_charge",
    "battery_discharge",
    "battery_net",
    "ev_charger",
];

/// The rules the hub applies when it mounts an enabled `[aladdin]` section, checked first so
/// `wrathd check` and startup name the setting to fix instead of failing at mount.
fn validate_aladdin_started(aladdin: &AladdinSection) -> Result<(), ConfigError> {
    use wrath_adapter_aladdin::host::{
        api_mode_from_config, is_valid_secret_handle, API_MODE_NAMES, MAX_CONFIRM_TIMEOUT_SECS,
    };
    use wrath_adapter_aladdin::AladdinApiMode;

    let invalid = |message: String| Err(ConfigError::Validation(message));
    let handles = [
        ("aladdin.secret_handle", Some(aladdin.secret_handle.trim())),
        (
            "aladdin.api_key_secret_handle",
            aladdin.api_key_secret_handle.as_deref().map(str::trim).filter(|h| !h.is_empty()),
        ),
    ];
    for (field, handle) in handles {
        let Some(handle) = handle else { continue };
        if handle.starts_with(SECRET_REFERENCE_PREFIX) && !is_valid_secret_handle(handle) {
            return invalid(format!(
                "{field} '{handle}' is not a name the vault can hold: after secret:// use one bare \
                 name of letters, digits, '.', '_' and '-', like secret://aladdin_oauth"
            ));
        }
    }

    let Some(mode) = api_mode_from_config(&aladdin.api_mode) else {
        let names: Vec<&str> = API_MODE_NAMES.iter().map(|(name, _)| *name).collect();
        return invalid(format!(
            "aladdin.api_mode '{}' is not one the hub speaks: use {}",
            aladdin.api_mode.trim(),
            names.join(", ")
        ));
    };

    if aladdin.confirm_timeout_secs > MAX_CONFIRM_TIMEOUT_SECS {
        return invalid(format!(
            "aladdin.confirm_timeout_secs must be {MAX_CONFIRM_TIMEOUT_SECS} or less, so a door's \
             answer arrives inside the minute the app and the wrath command wait for it"
        ));
    }

    let base = aladdin.api_base_url.trim();
    let hosts: Vec<&str> = aladdin
        .allowed_hosts
        .iter()
        .map(|host| host.trim())
        .filter(|host| !host.is_empty())
        .collect();
    // With allowed_hosts the hub dials out by host name, which it does only over https.
    if !hosts.is_empty() && !base.starts_with("https://") {
        return invalid(format!(
            "aladdin.api_base_url '{base}' must begin with https:// when aladdin.allowed_hosts is set"
        ));
    }
    if matches!(mode, AladdinApiMode::GenieOAuth2 | AladdinApiMode::GenieMobile) {
        let Some(host) = url::Url::parse(base)
            .ok()
            .and_then(|url| url.host_str().map(|host| host.trim_matches(['[', ']']).to_ascii_lowercase()))
        else {
            return invalid(format!(
                "aladdin.api_base_url '{base}' is not an address the hub can read: write it like \
                 https://api.example.com"
            ));
        };
        if hosts.is_empty() {
            // Without allowed_hosts the hub may reach only 127.0.0.1, a local test service.
            if host != "127.0.0.1" {
                return invalid(format!(
                    "aladdin.allowed_hosts must list {host}, the host of aladdin.api_base_url: \
                     without it the hub will not send the Genie sign-in anywhere. Add \
                     allowed_hosts = [\"{host}\"]"
                ));
            }
        } else if !hosts
            .iter()
            .any(|pattern| wrath_adapter_vault::host_matches_pattern(pattern, &host))
        {
            return invalid(format!(
                "aladdin.allowed_hosts [{}] does not include {host}, the host of \
                 aladdin.api_base_url, so the hub would refuse every request. Add \"{host}\"",
                hosts.join(", ")
            ));
        }
    }
    Ok(())
}

fn require_non_empty(value: &str, field: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

fn require_path_prefix(value: &str, field: &str) -> Result<(), ConfigError> {
    require_non_empty(value, field)?;
    if !value.starts_with('/') {
        return Err(ConfigError::Validation(format!(
            "{field} must be an absolute Path starting with '/'"
        )));
    }
    Ok(())
}

fn require_non_empty_option(value: Option<&str>, field: &str) -> Result<(), ConfigError> {
    match value {
        Some(text) if !text.trim().is_empty() => Ok(()),
        _ => Err(ConfigError::Validation(format!(
            "{field} must be set for this channel kind"
        ))),
    }
}

/// Requires an opaque `secret://` reference whose remainder is a flat Vault
/// secret name.
///
/// The Shelly, media and calendar Adapters resolve the handle through the Vault,
/// which only accepts `[A-Za-z0-9._-]{1,128}` — no path separators. Checking it
/// here keeps a plausible-looking `secret://adapters/media/token` from passing
/// validation and then aborting the boot at Adapter build time.
fn require_flat_secret_handle(value: Option<&str>, field: &str) -> Result<(), ConfigError> {
    require_secret_handle(value, field)?;
    if let Some(handle) = value.map(str::trim).filter(|handle| !handle.is_empty()) {
        let name = handle
            .strip_prefix(SECRET_REFERENCE_PREFIX)
            .unwrap_or_default();
        if !wrath_adapter_vault::is_valid_secret_name(name) {
            return Err(ConfigError::Validation(format!(
                "{field} must be a flat Vault secret name of [A-Za-z0-9._-]{{1,128}} after the secret:// prefix"
            )));
        }
    }
    Ok(())
}

/// Requires a path glob the bus would accept.
fn require_glob(value: &str, field: &str) -> Result<(), ConfigError> {
    require_non_empty(value, field)?;
    wrath_core::PathGlob::new(value.trim())
        .map_err(|err| ConfigError::Validation(format!("{field} is not a valid glob: {err}")))?;
    Ok(())
}

fn require_secret_handle(value: Option<&str>, field: &str) -> Result<(), ConfigError> {
    if let Some(handle) = value.map(str::trim).filter(|handle| !handle.is_empty()) {
        if !handle.starts_with(SECRET_REFERENCE_PREFIX) {
            return Err(ConfigError::Validation(format!(
                "{field} must be a secret:// Vault reference, never a raw secret"
            )));
        }
    }
    Ok(())
}

/// Rejects URLs that could smuggle a credential into a log line.
///
/// Only called for endpoint URLs that are printed by the section's redacting
/// `Debug`: embedded userinfo (`scheme://user:pass@host`) and query strings
/// (`?token=...`) are refused outright. Empty values are left to the per-kind
/// "must be set" checks.
fn require_url_hygiene(value: Option<&str>, field: &str) -> Result<(), ConfigError> {
    let Some(url) = value else {
        return Ok(());
    };
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    // The authority is everything after `scheme://` up to the path or fragment.
    let authority = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest)
        .split(['/', '#'])
        .next()
        .unwrap_or_default();
    if authority.contains('@') {
        return Err(ConfigError::Validation(format!(
            "{field} must not embed credentials (userinfo) in the URL; use a dedicated secret field or secret:// handle instead"
        )));
    }
    if trimmed.contains('?') {
        return Err(ConfigError::Validation(format!(
            "{field} must not carry a query string; query parameters can leak credentials into logs"
        )));
    }
    Ok(())
}

fn require_non_negative_rate(value: f64, field: &str) -> Result<(), ConfigError> {
    if !value.is_finite() || value < 0.0 {
        return Err(ConfigError::Validation(format!(
            "{field} ({value}) must be a finite value greater than or equal to zero"
        )));
    }
    Ok(())
}

fn validate_homekit_setup_code(code: &str) -> Result<(), ConfigError> {
    let trimmed = code.trim();
    let bytes = trimmed.as_bytes();
    let format_ok = bytes.len() == 10
        && bytes[3] == b'-'
        && bytes[6] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 3 || i == 6 || b.is_ascii_digit());
    if !format_ok {
        return Err(ConfigError::Validation(
            "homekit.setup_code must follow XXX-XX-XXX digit format".to_string(),
        ));
    }
    // Reject publicly documented / HAP-prohibited trivial setup codes.
    const DISALLOWED_SETUP_CODES: &[&str] = &[
        "000-00-000",
        "111-11-111",
        "222-22-222",
        "333-33-333",
        "444-44-444",
        "555-55-555",
        "666-66-666",
        "777-77-777",
        "888-88-888",
        "999-99-999",
        "123-45-678",
        "876-54-321",
        "111-22-333",
        "031-45-154",
    ];
    if DISALLOWED_SETUP_CODES.contains(&trimmed) {
        return Err(ConfigError::Validation(
            "homekit.setup_code must not be a trivial or well-known default code".to_string(),
        ));
    }
    Ok(())
}

fn toml_basic_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '$' => out.push_str("$$"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Core daemon identity, bind address and storage locations.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonSection {
    /// Stable bus identifier shared by federated peers.
    pub bus_id: String,
    /// Local HTTP API bind address.
    pub bind_addr: SocketAddr,
    /// Directory for daemon-owned data.
    pub data_dir: PathBuf,
    /// SQLite file holding Things, principals, Grants and Flows.
    pub state_db: PathBuf,
    /// Root bearer token. Never stored as a literal in the file.
    pub root_token: Option<String>,
    /// File containing the root bearer token (alternative to `root_token`).
    pub root_token_file: Option<PathBuf>,
    /// Tracing filter, e.g. `info`.
    pub log_level: String,
    /// Log line format: `human` (default) or `json`.
    pub log_format: LogFormat,
    /// House-safety profile: `standard` or `side_by_side_readonly`.
    pub safety_profile: SafetyProfile,
    /// Folder holding the web app's built files (`index.html` and its assets). When unset
    /// the hub looks next to its own binary, then in `/usr/share/wrath/ui`.
    pub ui_dir: Option<PathBuf>,
    /// Whether camera detections and doorbell rings are kept in history. One rule for the
    /// whole hub, applied by every integration that reports them (Cameras, Frigate, Nest,
    /// UniFi Protect, HomeKit doorbells). Off by default: they reach routines, the app and
    /// Apple Home as they happen, and are never stored or given to an assistant.
    pub keep_camera_events: bool,
    /// Names the hub answers to besides `localhost` and addresses written as numbers, such
    /// as `wrath.home.arpa` or `hub.example.com:443` (see `wrath_server::guard`). A request
    /// naming anything else is refused, so a web page cannot reach the hub by pointing its
    /// own name at it.
    pub allowed_hosts: Vec<String>,
    /// The home's one time zone, by its name in the time zone database (`Europe/Amsterdam`):
    /// routines' times and weekdays, the app's and the command line's day headers, and meter
    /// cycles are read in it. Unset means the zone of the computer the hub runs on.
    pub time_zone: Option<String>,
}

impl DaemonSection {
    /// The home's time zone: the one set in `time_zone`, else this computer's.
    pub fn home_zone(&self) -> Result<wrath_adapter_flow::HomeZone, ConfigError> {
        match self.time_zone.as_deref().map(str::trim) {
            Some(name) => wrath_adapter_flow::HomeZone::named(name)
                .map_err(|problem| ConfigError::Validation(format!("daemon.time_zone: {problem}"))),
            None => Ok(wrath_adapter_flow::HomeZone::of_this_computer()),
        }
    }

    /// The hub's one rule for keeping camera detections and doorbell rings in history.
    #[must_use]
    pub fn camera_event_history(&self) -> wrath_adapter_sdk::schemas::CameraEventHistory {
        wrath_adapter_sdk::schemas::CameraEventHistory::from_keep(self.keep_camera_events)
    }

    /// Which names the HTTP listener answers to.
    pub fn host_policy(&self) -> Result<wrath_server::HostPolicy, ConfigError> {
        wrath_server::HostPolicy::with_allowed_hosts(&self.allowed_hosts)
            .map_err(|problem| ConfigError::Validation(format!("daemon.allowed_hosts has {problem}")))
    }
}

impl Default for DaemonSection {
    fn default() -> Self {
        Self {
            bus_id: "wrath".to_string(),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], DEFAULT_BIND_PORT)),
            data_dir: PathBuf::from("wrath-data"),
            state_db: PathBuf::from("wrath-data/state.db"),
            root_token: None,
            root_token_file: None,
            log_level: "info".to_string(),
            log_format: LogFormat::Human,
            safety_profile: SafetyProfile::Standard,
            ui_dir: None,
            keep_camera_events: false,
            allowed_hosts: Vec::new(),
            time_zone: None,
        }
    }
}

impl fmt::Debug for DaemonSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonSection")
            .field("bus_id", &self.bus_id)
            .field("bind_addr", &self.bind_addr)
            .field("data_dir", &self.data_dir)
            .field("state_db", &self.state_db)
            .field("root_token", &self.root_token.as_ref().map(|_| REDACTED))
            .field("root_token_file", &self.root_token_file)
            .field("log_level", &self.log_level)
            .field("log_format", &self.log_format)
            .field("safety_profile", &self.safety_profile)
            .field("ui_dir", &self.ui_dir)
            .field("keep_camera_events", &self.keep_camera_events)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("time_zone", &self.time_zone)
            .finish()
    }
}

/// Encrypted Vault settings.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct VaultSection {
    /// Whether the Vault Adapter is started.
    pub enabled: bool,
    /// Sealed Vault database file.
    pub path: PathBuf,
    /// Passphrase that seals the Vault. Use `secret://` or an env placeholder.
    pub passphrase: Option<String>,
}

impl Default for VaultSection {
    fn default() -> Self {
        Self {
            enabled: false,
            path: PathBuf::from("wrath-data/vault.db"),
            passphrase: None,
        }
    }
}

impl fmt::Debug for VaultSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSection")
            .field("enabled", &self.enabled)
            .field("path", &self.path)
            .field("passphrase", &self.passphrase.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// Rolling-retention Event recorder settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct RecorderSection {
    /// Whether the recorder is started.
    pub enabled: bool,
    /// SQLite file for recorded Events. Defaults to `<data_dir>/recorder.db`.
    pub db_path: Option<PathBuf>,
    /// Maximum Event age retained, in days.
    pub max_age_days: Option<u64>,
    /// Maximum number of retained Events.
    pub max_events: Option<usize>,
    /// Seconds between retention purges.
    pub purge_interval_secs: u64,
}

impl Default for RecorderSection {
    fn default() -> Self {
        Self {
            enabled: false,
            db_path: None,
            max_age_days: Some(30),
            max_events: Some(1_000_000),
            purge_interval_secs: 3_600,
        }
    }
}

/// One recurring clock schedule.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ClockScheduleConfig {
    /// Schedule name, used as the emitted schema suffix.
    pub name: String,
    /// Period in milliseconds. `None` emits on an externally configured cadence.
    pub interval_ms: Option<u64>,
    /// Emit immediately at startup instead of after one interval.
    pub emit_on_start: bool,
}

/// Clock Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ClockSection {
    /// Whether the clock Adapter is started.
    pub enabled: bool,
    /// Declared schedules.
    pub schedules: Vec<ClockScheduleConfig>,
}

/// Sun Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SunSection {
    /// Whether the sun Adapter is started.
    pub enabled: bool,
    /// Observer latitude in degrees.
    pub latitude: f64,
    /// Observer longitude in degrees.
    pub longitude: f64,
    /// Clock Event glob that drives solar computations.
    pub clock_glob: String,
    /// Emit the current solar state immediately at startup.
    pub emit_on_start: bool,
}

impl Default for SunSection {
    fn default() -> Self {
        Self {
            enabled: false,
            latitude: 0.0,
            longitude: 0.0,
            clock_glob: "/adapters/clock/**".to_string(),
            emit_on_start: false,
        }
    }
}

/// Declarative Flow engine settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FlowsSection {
    /// Whether the Flow engine is started.
    pub enabled: bool,
    /// Cap on concurrent in-flight emit requests.
    pub max_concurrent_requests: usize,
    /// Flow definitions loaded at startup.
    pub definitions: Vec<FlowSpec>,
}

impl Default for FlowsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            max_concurrent_requests: 64,
            definitions: Vec::new(),
        }
    }
}

/// HA bridge Adapter settings.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HaBridgeSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// WebSocket endpoint of the upstream bridge.
    pub ws_url: String,
    /// Long-lived bearer token. Never a literal in the file.
    pub token: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// CIDR ranges the upstream endpoint may resolve to.
    pub allowed_cidrs: Vec<String>,
    /// Whether the bridge may issue write/service-call requests upstream.
    /// Defaults to `true` (fail-safe): the mirror never writes to HA unless
    /// an operator explicitly opts in.
    pub read_only: bool,
}

impl Default for HaBridgeSection {
    fn default() -> Self {
        Self {
            enabled: false,
            ws_url: String::new(),
            token: String::new(),
            owned_prefix: "/ha".to_string(),
            allowed_cidrs: Vec::new(),
            read_only: true,
        }
    }
}

impl fmt::Debug for HaBridgeSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HaBridgeSection")
            .field("enabled", &self.enabled)
            .field("ws_url", &self.ws_url)
            .field("token", &REDACTED)
            .field("owned_prefix", &self.owned_prefix)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("read_only", &self.read_only)
            .finish()
    }
}

/// Hue Adapter settings.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HueSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Bridge HTTPS base URL.
    pub base_url: String,
    /// Bridge application key. Never a literal in the file.
    pub application_key: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// CIDR ranges the bridge may resolve to.
    pub allowed_cidrs: Vec<String>,
    /// Optional pinned CA certificate for the bridge.
    pub pinned_ca_pem_path: Option<PathBuf>,
    /// The bridge certificate captured while pairing from the app, as a `secret://` vault
    /// handle, used instead of `pinned_ca_pem_path`.
    pub pinned_ca_secret: Option<String>,
    /// Explicitly allow cleartext `http://` to a local bridge or emulator.
    /// Defaults to `false` so bridges use pinned HTTPS unless opted in.
    pub allow_insecure_http: bool,
}

impl Default for HueSection {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: String::new(),
            application_key: String::new(),
            owned_prefix: "/hue".to_string(),
            allowed_cidrs: Vec::new(),
            pinned_ca_pem_path: None,
            pinned_ca_secret: None,
            allow_insecure_http: false,
        }
    }
}

impl fmt::Debug for HueSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HueSection")
            .field("enabled", &self.enabled)
            .field("base_url", &self.base_url)
            .field("application_key", &REDACTED)
            .field("owned_prefix", &self.owned_prefix)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("pinned_ca_pem_path", &self.pinned_ca_pem_path)
            .field("pinned_ca_secret", &self.pinned_ca_secret)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

/// Lutron Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct LutronSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Processor host or IPv4 literal.
    pub host: String,
    /// Processor server name used for its certificate.
    pub server_name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// CA certificate used to verify the processor.
    pub ca_cert_path: PathBuf,
    /// Client certificate presented to the processor.
    pub client_cert_path: PathBuf,
    /// Client private key presented to the processor.
    pub client_key_path: PathBuf,
    /// The bridge's CA certificate as a `secret://` vault handle, used instead of
    /// `ca_cert_path`. Pairing from the app seals the certificates there.
    pub ca_cert_secret: Option<String>,
    /// The client certificate as a `secret://` vault handle, instead of `client_cert_path`.
    pub client_cert_secret: Option<String>,
    /// The client private key as a `secret://` vault handle, instead of `client_key_path`.
    pub client_key_secret: Option<String>,
    /// CIDR ranges the processor may resolve to.
    pub allowed_cidrs: Vec<String>,
    /// When `true`, mounts zones and occupancy sensors under `<owned_prefix>/<area>/<name>`.
    pub friendly_paths: bool,
}

impl Default for LutronSection {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            server_name: "lutron-processor".to_string(),
            owned_prefix: "/lutron".to_string(),
            ca_cert_path: PathBuf::from("certs/lutron-ca.pem"),
            client_cert_path: PathBuf::from("certs/lutron-client.pem"),
            client_key_path: PathBuf::from("certs/lutron-client-key.pem"),
            ca_cert_secret: None,
            client_cert_secret: None,
            client_key_secret: None,
            allowed_cidrs: Vec::new(),
            friendly_paths: false,
        }
    }
}

/// Insteon Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct InsteonSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Serial port path for the PLM.
    pub serial_port: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Optional mapping from Insteon hex address (`"aa.bb.cc"`) to an explicit room/name Path.
    pub devices: std::collections::BTreeMap<String, String>,
    /// Linked addresses to skip without contacting them.
    pub ignore_addresses: Vec<String>,
    /// Only mount devices that answer a status query during discovery.
    pub hide_unresponsive: bool,
    /// Whether to poll each discovered device on startup so initial state is populated.
    pub poll_initial_status: bool,
}

impl Default for InsteonSection {
    fn default() -> Self {
        Self {
            enabled: false,
            serial_port: "/dev/ttyUSB0".to_string(),
            owned_prefix: "/insteon".to_string(),
            devices: std::collections::BTreeMap::new(),
            ignore_addresses: Vec::new(),
            hide_unresponsive: false,
            poll_initial_status: true,
        }
    }
}

/// HomeKit Adapter settings.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HomeKitSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Local bind address for the accessory server.
    pub bind_addr: SocketAddr,
    /// Advertised bridge name.
    pub bridge_name: String,
    /// Bonjour host name.
    pub host_name: String,
    /// Pairing setup code. Never a literal in the file.
    pub setup_code: String,
    /// Persisted pairing store (Ed25519 keys, paired controllers, AIDs).
    pub pairing_store_path: PathBuf,
    /// Which devices Apple Home sees and may control, as a path glob. The default, `/**`,
    /// offers every device of the home the bridge knows how to show.
    ///
    /// Protected requests need approval by default, regardless of scope.
    pub scope: String,
    /// Let paired Apple Home controllers operate protected devices without a second approval.
    pub allow_critical_control: bool,
    /// Primary paths to leave out of Apple Home, even within the bridge scope.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Also offer virtual groups as accessories alongside their members.
    #[serde(default)]
    pub include_groups: bool,
    /// Whether to advertise the bridge over mDNS.
    pub advertise_mdns: bool,
}

impl Default for HomeKitSection {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: SocketAddr::new(DEFAULT_HOMEKIT_IP, DEFAULT_HOMEKIT_PORT),
            bridge_name: "Wrath".to_string(),
            host_name: "wrath-bridge".to_string(),
            setup_code: String::new(),
            pairing_store_path: PathBuf::from("wrath-data/homekit-pairings.json"),
            scope: DEFAULT_HOMEKIT_SCOPE.to_string(),
            allow_critical_control: false,
            exclude: Vec::new(),
            include_groups: false,
            advertise_mdns: true,
        }
    }
}

impl fmt::Debug for HomeKitSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeKitSection")
            .field("enabled", &self.enabled)
            .field("bind_addr", &self.bind_addr)
            .field("bridge_name", &self.bridge_name)
            .field("host_name", &self.host_name)
            .field("setup_code", &REDACTED)
            .field("pairing_store_path", &self.pairing_store_path)
            .field("scope", &self.scope)
            .field("exclude", &self.exclude)
            .field("include_groups", &self.include_groups)
            .field("allow_critical_control", &self.allow_critical_control)
            .field("advertise_mdns", &self.advertise_mdns)
            .finish()
    }
}

/// MQTT Adapter settings.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct MqttSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Broker host or IPv4 literal.
    pub host: String,
    /// Broker port.
    pub port: u16,
    /// Client identifier presented to the broker.
    pub client_id: String,
    /// Optional broker username.
    pub username: Option<String>,
    /// Optional broker password. Never a literal in the file.
    pub password: Option<String>,
    /// Prefix used for discovery documents.
    pub discovery_prefix: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// CIDR ranges the broker may resolve to.
    pub allowed_cidrs: Vec<String>,
    /// Dial the broker over TLS (usually port 8883).
    pub tls: bool,
    /// Optional path to a PEM CA certificate trusted for the MQTT broker when `tls = true`.
    pub ca_pem_path: Option<PathBuf>,
    /// Skip Zigbee2MQTT bridge devices announced over MQTT discovery.
    ///
    /// When omitted, defaults to `true` if `[zigbee]` is enabled and `false` otherwise.
    pub skip_z2m_bridge_devices: Option<bool>,
}

impl Default for MqttSection {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 1883,
            client_id: "wrath-daemon".to_string(),
            username: None,
            password: None,
            discovery_prefix: wrath_adapter_mqtt::MqttAdapterConfig::default().discovery_prefix,
            owned_prefix: "/mqtt".to_string(),
            allowed_cidrs: Vec::new(),
            tls: false,
            ca_pem_path: None,
            skip_z2m_bridge_devices: None,
        }
    }
}

impl fmt::Debug for MqttSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqttSection")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("client_id", &self.client_id)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("discovery_prefix", &self.discovery_prefix)
            .field("owned_prefix", &self.owned_prefix)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("tls", &self.tls)
            .field("ca_pem_path", &self.ca_pem_path)
            .field("skip_z2m_bridge_devices", &self.skip_z2m_bridge_devices)
            .finish()
    }
}

/// Weather Adapter settings (public Met.no Locationforecast 2.0 or NWS).
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct WeatherSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Provider name: `"metno"` (default) or `"nws"`.
    pub provider: String,
    /// Latitude in degrees (`-90.0..=90.0`), used by Met.no.
    pub latitude: f64,
    /// Longitude in degrees (`-180.0..=180.0`), used by Met.no.
    pub longitude: f64,
    /// NWS forecast endpoint path (e.g. `"/gridpoints/EXAMPLE/1,1/forecast"`), used by NWS.
    pub forecast_path: Option<String>,
    /// Path prefix owned on the bus (default `"/weather"`).
    pub owned_prefix: String,
    /// Poll interval in seconds (clamped to `>= 60`, default `600`).
    pub poll_interval_secs: u64,
}

impl Default for WeatherSection {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "metno".to_string(),
            latitude: 0.0,
            longitude: 0.0,
            forecast_path: None,
            owned_prefix: "/weather".to_string(),
            poll_interval_secs: 600,
        }
    }
}

/// Aladdin garage-door Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AladdinSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// API dialect: `"legacy_rest"` (default), `"genie_oauth2"` or `"genie_mobile"`.
    ///
    /// The two Genie dialects confirm a command's end state before answering it; the placeholder
    /// `legacy_rest` surface answers from the command reply.
    pub api_mode: String,
    /// API base URL of the bridge or Genie cloud endpoint.
    pub api_base_url: String,
    /// Vault reference holding the account sign-in, `secret://<bare name>`.
    ///
    /// Defaults to `secret://aladdin_oauth`, the name `wrathd vault seal-oauth --adapter
    /// /adapters/aladdin --name aladdin_oauth` saves.
    pub secret_handle: String,
    /// Optional vault reference holding the vendor API key, injected as `x-api-key`.
    ///
    /// Both Genie surfaces authenticate a request twice: a static partner key plus a bearer
    /// token. The key is a separate sealed secret, so it is named separately here.
    pub api_key_secret_handle: Option<String>,
    /// Hosts the bridge may resolve to.
    pub allowed_hosts: Vec<String>,
    /// Clock Event glob that refreshes door state.
    pub clock_glob: String,
    /// Door identifiers opened at startup.
    pub initial_doors: Vec<String>,
    /// Prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// How long an open or close may wait for the device to report the requested end state.
    ///
    /// A wait that expires is answered with an explicit `confirmation_timeout` error; it is never
    /// reported as a success.
    pub confirm_timeout_secs: u64,
    /// How long the host waits between two status reads while confirming a command.
    pub confirm_poll_interval_ms: u64,
    /// How long a door may keep reporting its starting position before the command is treated
    /// as reversed.
    ///
    /// Real Genie openers sound a UL-325 five second warning beep before moving and the cloud
    /// reports a new state only after its next poll, so three two-second poll intervals are too
    /// short and falsely report `door_reversed`. Defaults to 25 seconds.
    pub startup_grace_secs: u64,
    /// Door id to bus path, for deployments that want human-readable paths.
    ///
    /// A path may be written absolute (it must sit under `owned_prefix`) or relative to it. Every
    /// door that is not listed keeps the default `<owned_prefix>/doors/<door id>` path.
    pub friendly_paths: std::collections::BTreeMap<String, String>,
}

impl Default for AladdinSection {
    fn default() -> Self {
        Self {
            enabled: false,
            api_mode: "legacy_rest".to_string(),
            api_base_url: String::new(),
            secret_handle: wrath_adapter_aladdin::host::DEFAULT_SECRET_HANDLE.to_string(),
            api_key_secret_handle: None,
            allowed_hosts: Vec::new(),
            clock_glob: "/adapters/clock/**".to_string(),
            initial_doors: Vec::new(),
            owned_prefix: "/aladdin".to_string(),
            confirm_timeout_secs: 45,
            confirm_poll_interval_ms: 2_000,
            startup_grace_secs: 25,
            friendly_paths: std::collections::BTreeMap::new(),
        }
    }
}

/// Discovery Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoverySection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Enable mDNS browsing.
    pub mdns: bool,
    /// Enable SSDP browsing.
    pub ssdp: bool,
    /// Send bounded periodic mDNS PTR and SSDP M-SEARCH queries (exponential backoff up to 20 min).
    pub search: bool,
    /// Cap on concurrently tracked discovery candidates.
    pub max_active_candidates: usize,
}

impl Default for DiscoverySection {
    fn default() -> Self {
        Self {
            enabled: false,
            mdns: true,
            ssdp: true,
            search: true,
            max_active_candidates: 128,
        }
    }
}

/// One trusted federation peer.
#[derive(Debug, Default, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FederationPeerConfig {
    /// Peer principal name used in Grants.
    pub principal: String,
    /// Local mount prefix that maps the peer's tree.
    pub mount_prefix: String,
    /// Prefix the peer uses for its own tree, when it differs.
    pub remote_prefix: Option<String>,
    /// Whether the peer's Grants are trusted for local egress.
    pub trusted: bool,
}

/// Federation hub settings (accepts edges).
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FederationHubSection {
    /// Whether the hub listener is started.
    pub enabled: bool,
    /// Local bind address for the hub.
    pub bind_addr: SocketAddr,
    /// WebSocket path served by the hub.
    pub ws_path: String,
    /// Trusted peers accepted by the hub.
    pub peers: Vec<FederationPeerConfig>,
}

impl Default for FederationHubSection {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8790)),
            ws_path: "/federation".to_string(),
            peers: Vec::new(),
        }
    }
}

/// Federation edge settings (connects to a hub).
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FederationEdgeSection {
    /// Whether the edge connection is started.
    pub enabled: bool,
    /// Hub WebSocket URL.
    pub hub_url: String,
    /// Bearer token presented to the hub. Never a literal in the file.
    pub bearer_token: String,
    /// Local prefix this node exposes to the hub.
    pub local_prefix: String,
    /// Prefix the hub's tree is mounted under locally.
    pub remote_prefix: String,
}

impl Default for FederationEdgeSection {
    fn default() -> Self {
        Self {
            enabled: false,
            hub_url: String::new(),
            bearer_token: String::new(),
            local_prefix: "/local".to_string(),
            remote_prefix: "/remote".to_string(),
        }
    }
}

impl fmt::Debug for FederationEdgeSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FederationEdgeSection")
            .field("enabled", &self.enabled)
            .field("hub_url", &self.hub_url)
            .field("bearer_token", &REDACTED)
            .field("local_prefix", &self.local_prefix)
            .field("remote_prefix", &self.remote_prefix)
            .finish()
    }
}

/// Federation configuration: at most one of hub or edge in practice.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FederationSection {
    /// Hub role settings.
    pub hub: Option<FederationHubSection>,
    /// Edge role settings.
    pub edge: Option<FederationEdgeSection>,
}

/// Loopback plus RFC 1918 ranges: the default allow-list for local Adapters.
fn default_adapter_cidrs() -> Vec<String> {
    vec![
        "127.0.0.1/32".to_string(),
        "::1/128".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
    ]
}

/// Guided-setup (onboarding) Adapter settings.
///
/// The setup Adapter surfaces the unverified discovery candidates found on the
/// local network and guides a multi-step onboarding flow: an operator picks a
/// candidate, works through the steps that configure it, and every step seals
/// the credential it collected into the Vault. It never invents Grants or
/// Things, so a candidate only goes live through an explicit operator action
/// elsewhere. It is disabled in the generated template (`wrathd init` writes
/// `enabled = false`); enabling it is an explicit opt-in. Under
/// [`SafetyProfile::SideBySideReadonly`] it is optional: it may be enabled, but
/// a Hue or Lutron link-button pairing still presses the local bridge button
/// and stores the local bridge key it returns.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SetupSection {
    /// Whether the setup Adapter is started.
    pub enabled: bool,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Strictly local CIDRs the onboarding pairing/bridge steps may contact
    /// outbound. This is **not** a client access ACL: it constrains where the
    /// onboarding flows can reach, not who may call the daemon. Every entry must
    /// be loopback, RFC 1918, link-local or ULA (`0.0.0.0/0` is rejected).
    pub allowed_cidrs: Vec<String>,
    /// Cap on concurrently running setup Flows.
    pub max_active_flows: usize,
    /// Cap on discovery candidates offered during setup.
    pub max_discovered_candidates: usize,
}

impl Default for SetupSection {
    fn default() -> Self {
        Self {
            enabled: false,
            owned_prefix: "/adapters/setup".to_string(),
            allowed_cidrs: default_adapter_cidrs(),
            max_active_flows: 32,
            max_discovered_candidates: 128,
        }
    }
}

/// HomeKit controller (accessory-mode) Adapter settings.
///
/// This is the reverse of the HomeKit bridge: Wrath *pairs with* an existing
/// HomeKit accessory and mirrors it.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HomeKitControllerSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Pairing endpoint of the accessory (its HAP port).
    pub target: Option<SocketAddr>,
    /// HAP setup code used for the initial pairing. Never a literal in the file.
    pub setup_code: Option<String>,
    /// Label used when the controller advertises itself.
    pub accessory_label: String,
    /// Stable controller identifier persisted across restarts.
    pub controller_id: String,
    /// Persisted pairing store (Ed25519 keys, paired accessories).
    pub pairing_store_path: PathBuf,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
}

impl Default for HomeKitControllerSection {
    fn default() -> Self {
        Self {
            enabled: false,
            target: None,
            setup_code: None,
            accessory_label: "homekit-accessory".to_string(),
            controller_id: "wrath-controller".to_string(),
            pairing_store_path: PathBuf::from("wrath-data/homekit-controller-pairings.json"),
            owned_prefix: "/homekit".to_string(),
        }
    }
}

impl fmt::Debug for HomeKitControllerSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeKitControllerSection")
            .field("enabled", &self.enabled)
            .field("target", &self.target)
            .field("setup_code", &self.setup_code.as_ref().map(|_| REDACTED))
            .field("accessory_label", &self.accessory_label)
            .field("controller_id", &self.controller_id)
            .field("pairing_store_path", &self.pairing_store_path)
            .field("owned_prefix", &self.owned_prefix)
            .finish()
    }
}

/// Declarative JSON field mapping shared by HTTP webhooks and poll targets.
///
/// Mirrors [`wrath_adapter_http::PayloadMapping`] one-for-one so the daemon can build
/// the Adapter's mapping without inventing a second vocabulary: `fields` maps an
/// output field name to a JSON selector (JSON Pointer `/a/b` or dot/bracket
/// `a.b[0].c`), `optional_fields` names the outputs that may be absent, and
/// `static_fields` are merged verbatim.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HttpMappingSection {
    /// Versioned Wrath schema the normalized payload is emitted under.
    pub schema: String,
    /// `output_field_name -> json_selector`.
    pub fields: std::collections::BTreeMap<String, String>,
    /// Output names that may be absent from the source JSON.
    pub optional_fields: Vec<String>,
    /// Static key/value pairs merged into the normalized payload.
    pub static_fields: std::collections::BTreeMap<String, serde_json::Value>,
    /// Optional selector whose value becomes the Event idempotency key.
    pub idempotency_field: Option<String>,
}

/// One inbound HMAC-verified HTTP webhook route.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HttpWebhookSection {
    /// Route id: `POST /webhooks/{route_id}`.
    pub route_id: String,
    /// Wrath path the normalized Event is emitted on.
    pub thing_path: String,
    /// Shared HMAC-SHA256 secret. Must be an `${ENV_VAR}` placeholder, never a literal.
    pub secret: Option<String>,
    /// Manifest secret handle declared when `secret` is configured.
    pub secret_handle: Option<String>,
    /// Header carrying the HMAC signature.
    pub signature_header: String,
    /// Header carrying the replay-window timestamp.
    pub timestamp_header: String,
    /// Replay window in seconds; `None` disables timestamp verification.
    pub replay_window_secs: Option<i64>,
    /// JSON field mapping.
    pub mapping: HttpMappingSection,
}

impl Default for HttpWebhookSection {
    fn default() -> Self {
        Self {
            route_id: String::new(),
            thing_path: String::new(),
            secret: None,
            secret_handle: None,
            signature_header: "X-Wrath-Signature".to_string(),
            timestamp_header: "X-Wrath-Timestamp".to_string(),
            replay_window_secs: None,
            mapping: HttpMappingSection::default(),
        }
    }
}

impl fmt::Debug for HttpWebhookSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpWebhookSection")
            .field("route_id", &self.route_id)
            .field("thing_path", &self.thing_path)
            .field("secret", &self.secret.as_ref().map(|_| REDACTED))
            .field("secret_handle", &self.secret_handle)
            .field("signature_header", &self.signature_header)
            .field("timestamp_header", &self.timestamp_header)
            .field("replay_window_secs", &self.replay_window_secs)
            .field("mapping", &self.mapping)
            .finish()
    }
}

/// One clock-driven outbound HTTP JSON poll target.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HttpPollTargetSection {
    /// Operator-chosen target name (also used for the implicit secret handle).
    pub name: String,
    /// Outbound URL. Must be `http`/`https` with no embedded credentials.
    pub url: String,
    /// Wrath path the normalized Event is emitted on.
    pub thing_path: String,
    /// Extra request headers. Any credential-bearing header requires `secret_handle`.
    pub headers: std::collections::BTreeMap<String, String>,
    /// Opaque `secret://` Vault reference declared in the manifest.
    pub secret_handle: Option<String>,
    /// Poll once every N `clock.tick@1` events.
    pub every_n_ticks: u64,
    /// Per-request timeout in milliseconds.
    pub timeout_ms: u64,
    /// Maximum response body size in bytes.
    pub max_response_bytes: usize,
    /// Suppress emitting identical consecutive normalized payloads.
    pub change_only: bool,
    /// JSON field mapping.
    pub mapping: HttpMappingSection,
}

impl Default for HttpPollTargetSection {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            thing_path: String::new(),
            headers: std::collections::BTreeMap::new(),
            secret_handle: None,
            every_n_ticks: 1,
            timeout_ms: 5_000,
            max_response_bytes: 2 * 1024 * 1024,
            change_only: false,
            mapping: HttpMappingSection::default(),
        }
    }
}

/// Unified HTTP Adapter settings: inbound HMAC webhooks and clock-driven polling.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HttpSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name (becomes the `/adapters/<name>` principal).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Local bind address for the webhook server. `None` binds `127.0.0.1:0`.
    pub bind_addr: Option<SocketAddr>,
    /// Clock glob that drives the poller.
    pub clock_glob: String,
    /// CIDR ranges the poller may reach. Empty keeps the Adapter's loopback-only default.
    pub allowed_cidrs: Vec<String>,
    /// Maximum inbound webhook body size in bytes.
    pub max_webhook_body_bytes: usize,
    /// Inbound webhook routes.
    pub webhooks: Vec<HttpWebhookSection>,
    /// Outbound poll targets.
    pub poll_targets: Vec<HttpPollTargetSection>,
}

impl Default for HttpSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "wrath-adapter-http".to_string(),
            owned_prefix: "/adapters/http".to_string(),
            bind_addr: None,
            clock_glob: "/adapters/clock/**".to_string(),
            allowed_cidrs: Vec::new(),
            max_webhook_body_bytes: 2 * 1024 * 1024,
            webhooks: Vec::new(),
            poll_targets: Vec::new(),
        }
    }
}

/// ESPHome native-API Adapter settings.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct EsphomeSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Device host or IP literal.
    pub host: String,
    /// Native API port.
    pub port: u16,
    /// API encryption key. Never a literal in the file.
    pub encryption_key: Option<String>,
    /// Reject a device whose advertised node name differs from this value.
    pub expected_node_name: Option<String>,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// CIDR ranges the device may resolve to.
    pub allowed_cidrs: Vec<String>,
    /// Cap on Entities mirrored from the device.
    pub max_entities: usize,
}

impl Default for EsphomeSection {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 6053,
            encryption_key: None,
            expected_node_name: None,
            owned_prefix: "/esphome".to_string(),
            allowed_cidrs: Vec::new(),
            max_entities: 512,
        }
    }
}

impl fmt::Debug for EsphomeSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EsphomeSection")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "encryption_key",
                &self.encryption_key.as_ref().map(|_| REDACTED),
            )
            .field("expected_node_name", &self.expected_node_name)
            .field("owned_prefix", &self.owned_prefix)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("max_entities", &self.max_entities)
            .finish()
    }
}

/// Z-Wave JS server Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ZwaveSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// WebSocket endpoint of the Z-Wave JS server.
    pub server_url: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// CIDR ranges the server may resolve to.
    pub allowed_cidrs: Vec<String>,
}

impl Default for ZwaveSection {
    fn default() -> Self {
        Self {
            enabled: false,
            server_url: "ws://127.0.0.1:3000".to_string(),
            owned_prefix: "/zwave".to_string(),
            allowed_cidrs: Vec::new(),
        }
    }
}

/// Controller mode for the Matter integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatterMode {
    /// Connect to an external Matter WebSocket server (default).
    #[default]
    Sidecar,
    /// Run Wrath's built-in native Matter controller over local UDP, backed by the vault.
    Native,
}

/// Matter Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct MatterSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Controller mode: `"sidecar"` (default) or `"native"`.
    pub mode: MatterMode,
    /// WebSocket endpoint of the Matter controller bridge (used in `"sidecar"` mode).
    pub ws_url: String,
    /// Optional local UDP bind address for `"native"` mode (defaults to dual-stack `[::]:0`).
    pub bind_addr: Option<SocketAddr>,
    /// Optional folder of Matter PAA root certificates (`.der` and `.pem`) for `"native"` mode.
    pub paa_trust_dir: Option<PathBuf>,
    /// Optional folder of Matter CD signing certificates (`.der` and `.pem`) for `"native"` mode.
    pub cd_trust_dir: Option<PathBuf>,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// CIDR ranges the endpoint may resolve to (used in `"sidecar"` mode).
    pub allowed_cidrs: Vec<String>,
}

impl Default for MatterSection {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: MatterMode::Sidecar,
            ws_url: "ws://127.0.0.1:5580/ws".to_string(),
            bind_addr: None,
            paa_trust_dir: None,
            cd_trust_dir: None,
            owned_prefix: "/matter".to_string(),
            allowed_cidrs: Vec::new(),
        }
    }
}

/// Transport used by one notification channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NotifyChannelKind {
    /// ntfy topic over HTTP(S).
    Ntfy,
    /// Pushover application API.
    Pushover,
    /// Generic JSON webhook.
    Webhook,
    /// In-memory sink used by tests and dry runs.
    #[default]
    Mock,
}

/// One notification channel.
///
/// Credentials are always referenced, never inline: `secret_handle` and
/// `user_secret_handle` are `secret://` Vault references.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyChannelConfig {
    /// Channel name, unique within `[notify]`.
    pub name: String,
    /// Transport kind.
    pub kind: NotifyChannelKind,
    /// Endpoint URL (ntfy server or webhook receiver). Must not embed userinfo
    /// (`https://user:pass@host`) or a query string (`?token=...`); credentials
    /// belong in `secret_handle`/`user_secret_handle`.
    pub url: Option<String>,
    /// ntfy topic.
    pub topic: Option<String>,
    /// Vault reference holding the channel credential.
    pub secret_handle: Option<String>,
    /// Vault reference holding the per-user credential (Pushover user key).
    pub user_secret_handle: Option<String>,
    /// Optional target device name.
    pub device: Option<String>,
}

/// Notification Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct NotifySection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Channel used when an Event does not name one.
    pub default_channel: String,
    /// Outbound egress rule: CIDR ranges a notification destination may resolve
    /// to. This constrains where deliveries leave the host, not who may call the
    /// Adapter.
    pub allowed_cidrs: Vec<String>,
    /// Outbound egress rule: host names a notification destination may resolve
    /// to. Mutually exclusive with `allowed_cidrs`.
    pub allowed_hosts: Vec<String>,
    /// Declared channels.
    pub channels: Vec<NotifyChannelConfig>,
}

impl Default for NotifySection {
    fn default() -> Self {
        Self {
            enabled: false,
            owned_prefix: "/notify".to_string(),
            default_channel: "default".to_string(),
            allowed_cidrs: Vec::new(),
            allowed_hosts: Vec::new(),
            channels: Vec::new(),
        }
    }
}

/// One geofence zone used by the presence Adapter.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PresenceZoneConfig {
    /// Zone name.
    pub name: String,
    /// Zone centre latitude in degrees.
    pub lat: f64,
    /// Zone centre longitude in degrees.
    pub lon: f64,
    /// Zone radius in metres. Must be greater than zero.
    pub radius_m: f64,
}

/// Presence Adapter settings.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct PresenceSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Tracked person slugs.
    pub people: Vec<String>,
    /// Clock Event glob that drives staleness evaluation.
    pub clock_glob: Option<String>,
    /// Geofence zones.
    pub zones: Vec<PresenceZoneConfig>,
    /// Optional local bind address for the signed webhook.
    pub webhook_bind: Option<SocketAddr>,
    /// One UniFi client MAC address per person slug.
    pub wifi_macs: std::collections::BTreeMap<String, String>,
    /// Per-person HMAC secrets: environment placeholders or Presence vault handles.
    pub webhook_secrets: std::collections::BTreeMap<String, String>,
}

impl Default for PresenceSection {
    fn default() -> Self {
        Self {
            enabled: false,
            owned_prefix: "/presence".to_string(),
            people: Vec::new(),
            clock_glob: Some("/adapters/clock/**".to_string()),
            zones: Vec::new(),
            webhook_bind: None,
            wifi_macs: std::collections::BTreeMap::new(),
            webhook_secrets: std::collections::BTreeMap::new(),
        }
    }
}

impl fmt::Debug for PresenceSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: Vec<(&String, &str)> = self
            .webhook_secrets
            .keys()
            .map(|person| (person, REDACTED))
            .collect();
        f.debug_struct("PresenceSection")
            .field("enabled", &self.enabled)
            .field("owned_prefix", &self.owned_prefix)
            .field("people", &self.people)
            .field("clock_glob", &self.clock_glob)
            .field("zones", &self.zones)
            .field("webhook_bind", &self.webhook_bind)
            .field("wifi_macs", &self.wifi_macs.keys())
            .field("webhook_secrets", &redacted)
            .finish()
    }
}

/// One Energy role binding.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct EnergyBindingConfig {
    /// Path glob whose Events carry the reading.
    pub glob: String,
    /// Role the reading plays in the energy balance.
    pub role: String,
}

/// Energy Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct EnergySection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Path glob of Events that carry meter readings.
    pub subscribe_glob: String,
    /// ISO 4217 currency code used in rolled-up Facts.
    pub currency: String,
    /// Exact Thing path publishing dated electricity rates.
    pub price_source: Option<String>,
    /// Fixed offset in minutes. Unset follows the home's time zone including clock changes.
    pub utc_offset_minutes: Option<i32>,
    /// Fallback import price per kWh.
    pub default_import_rate: f64,
    /// Fallback export price per kWh.
    pub default_export_rate: f64,
    /// Emit a rolled-up Fact on every accepted reading.
    pub emit_on_update: bool,
    /// Accept role hints declared by Adapters themselves.
    pub allow_self_declared_roles: bool,
    /// Explicit path-to-role bindings.
    pub bindings: Vec<EnergyBindingConfig>,
}

impl EnergySection {
    /// The offset from UTC, in minutes, readings are bucketed into days with: the one set,
    /// else the home's time zone's at `now`.
    pub fn day_offset_minutes(&self, home: &wrath_adapter_flow::HomeZone, now: chrono::DateTime<chrono::Utc>) -> i32 {
        self.utc_offset_minutes.unwrap_or_else(|| home.offset_minutes_at(now))
    }
}

impl Default for EnergySection {
    fn default() -> Self {
        Self {
            enabled: false,
            owned_prefix: wrath_adapter_energy::DEFAULT_OWNED_PREFIX.to_string(),
            subscribe_glob: "/**".to_string(),
            currency: "USD".to_string(),
            price_source: None,
            utc_offset_minutes: None,
            default_import_rate: 0.15,
            default_export_rate: 0.05,
            emit_on_update: true,
            allow_self_declared_roles: false,
            bindings: Vec::new(),
        }
    }
}

/// Maximum number of upstream endpoints one section may declare.
///
/// Every declared endpoint becomes its own Adapter process, mount and
/// subscription set, so the count is capped rather than left to the operator.
const MAX_DECLARED_DEVICES: usize = 64;

/// Maximum number of path segments a camera path may have.
const MAX_CAMERA_PATH_SEGMENTS: usize = 16;

/// Minimum number of path segments a camera path must have.
const MIN_CAMERA_PATH_SEGMENTS: usize = 2;

/// Modular configuration Adapter settings (`home.toml`, `rooms.toml`, `flows/*.toml`).
///
/// The Adapter owns one Thing at `/adapters/config` and answers `config.*.request@1`
/// requests against a versioned on-disk tree. It writes only inside `root`.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigAdapterSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Directory holding the configuration tree. Defaults to `<data_dir>/config`.
    pub root: Option<PathBuf>,
}

/// Encrypted-backup Adapter settings.
///
/// `passphrase` must be an `${ENV_VAR}` placeholder (see [`SECRET_FIELDS`]); it is
/// handed to the Adapter through a zeroizing in-process source and never travels on
/// the bus. Restore stays refused until `restore_roots` names at least one directory.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct BackupSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Directory holding the `.wrathbak` archives. Defaults to `<data_dir>/backups`.
    pub archive_dir: Option<PathBuf>,
    /// Opaque key id accepted in backup requests (`[a-z0-9_-]{1,64}`).
    pub key_id: String,
    /// Archive passphrase. Must be an `${ENV_VAR}` placeholder when the Adapter is enabled.
    #[serde(skip_serializing)]
    pub passphrase: Option<String>,
    /// Number of newest archives kept by retention pruning.
    pub retention_keep: usize,
    /// Whether `recorder.db` is part of the default bundle.
    pub include_recorder: bool,
    /// Directories a restore target must lie inside. Empty keeps restore refused.
    pub restore_roots: Vec<PathBuf>,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
}

impl Default for BackupSection {
    fn default() -> Self {
        Self {
            enabled: false,
            archive_dir: None,
            key_id: "backup-main".to_string(),
            passphrase: None,
            retention_keep: 5,
            include_recorder: false,
            restore_roots: Vec::new(),
            owned_prefix: "/adapters/backup".to_string(),
        }
    }
}

impl fmt::Debug for BackupSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupSection")
            .field("enabled", &self.enabled)
            .field("archive_dir", &self.archive_dir)
            .field("key_id", &self.key_id)
            .field("passphrase", &self.passphrase.as_ref().map(|_| REDACTED))
            .field("retention_keep", &self.retention_keep)
            .field("include_recorder", &self.include_recorder)
            .field("restore_roots", &self.restore_roots)
            .field("owned_prefix", &self.owned_prefix)
            .finish()
    }
}

/// Passive diagnostics Adapter settings.
///
/// The Adapter only observes the bus, emits health Facts on its own prefix and
/// answers a redacted bundle export. It never writes to another Adapter and
/// declares no egress, so it is safe under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct DiagnosticsSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Milliseconds without a Fact before a subject is `stale`.
    pub stale_after_ms: u64,
    /// Milliseconds without a Fact before a subject is `offline`.
    pub offline_after_ms: u64,
    /// Expected reporting interval used to count missed intervals.
    pub expected_interval_ms: Option<u64>,
    /// Maximum number of tracked subjects.
    pub max_tracked: usize,
    /// Liveness evaluation cadence in milliseconds.
    pub evaluate_interval_ms: u64,
    /// Emit a system-health Fact every `n` evaluation ticks.
    pub system_health_every_ticks: u32,
    /// Maximum size of an exported bundle in bytes.
    pub max_bundle_bytes: usize,
    /// Multiple of `offline_after_ms` after which an offline subject is forgotten.
    pub offline_expiry_multiple: u32,
}

impl Default for DiagnosticsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            owned_prefix: "/adapters/diagnostics".to_string(),
            stale_after_ms: 5 * 60 * 1_000,
            offline_after_ms: 30 * 60 * 1_000,
            expected_interval_ms: None,
            max_tracked: 4_096,
            evaluate_interval_ms: 1_000,
            system_health_every_ticks: 1,
            max_bundle_bytes: 512 * 1024,
            offline_expiry_multiple: 24,
        }
    }
}

/// One input boolean helper.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HelperInputBoolean {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// State held at startup.
    pub initial: bool,
}

/// One input number helper.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HelperInputNumber {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Inclusive lower bound.
    pub min: f64,
    /// Inclusive upper bound.
    pub max: f64,
    /// Step granularity; must be finite and greater than zero.
    pub step: f64,
    /// Value held at startup.
    pub initial: f64,
    /// Optional unit label.
    pub unit: Option<String>,
}

/// One input select helper.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HelperInputSelect {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Strict allowlist of options.
    pub options: Vec<String>,
    /// Option held at startup; defaults to the first option.
    pub initial: Option<String>,
}

/// One counter helper.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HelperCounter {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Value held at startup and restored by `reset`.
    pub initial: i64,
    /// Default step for increment/decrement.
    pub step: i64,
    /// Optional inclusive lower bound.
    pub min: Option<i64>,
    /// Optional inclusive upper bound.
    pub max: Option<i64>,
}

impl Default for HelperCounter {
    fn default() -> Self {
        Self {
            path: String::new(),
            name: String::new(),
            initial: 0,
            step: 1,
            min: None,
            max: None,
        }
    }
}

/// One timer helper.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HelperTimer {
    /// Absolute Thing path of this helper.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Default run duration in seconds.
    pub duration_secs: f64,
}

/// One member Thing of a virtual group.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HelperGroupMember {
    /// Absolute path of the member Thing.
    pub path: String,
    /// Schema this member reports its on/off state under (`name@major`).
    pub state_schema: String,
    /// Optional schema this member reports a `0.0..=1.0` level under.
    pub level_schema: Option<String>,
    /// Whether this group may ever send a Request to this member. Defaults to
    /// `true`; set it to `false` for a member that may only be observed.
    pub commandable: bool,
}

impl Default for HelperGroupMember {
    fn default() -> Self {
        Self {
            path: String::new(),
            state_schema: String::new(),
            level_schema: None,
            commandable: true,
        }
    }
}

/// One virtual group helper.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HelperGroup {
    /// Absolute Thing path of the group.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Group kind: `"light"`, `"switch"` or `"binary_sensor"`.
    pub kind: String,
    /// Member Things.
    pub members: Vec<HelperGroupMember>,
}

/// One utility meter helper.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HelperUtilityMeter {
    /// Absolute Thing path of the meter.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Absolute path of the source Thing.
    pub source_path: String,
    /// Source counter: `"energy_kwh"`, `"power_watts"`, `"energy"` or `"power"`.
    pub source: String,
    /// Reset cycle: `"daily"`, `"weekly"` or `"monthly"`.
    pub cycle: String,
}

/// One numeric source an aggregate sensor tracks.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HelperAggregateSource {
    /// Absolute path of the source Thing.
    pub path: String,
    /// Schema the source reports under (`name@major`).
    pub schema: String,
    /// Payload field holding the numeric value.
    pub field: String,
}

/// One aggregate sensor helper.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HelperAggregate {
    /// Absolute Thing path of the aggregate sensor.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Numeric sources to aggregate.
    pub sources: Vec<HelperAggregateSource>,
    /// Optional unit label.
    pub unit: Option<String>,
}

/// One virtual proxy helper mirroring a target device with optional failover and transform.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ProxySection {
    /// Absolute Thing path of this proxy (must lie under `helpers.owned_prefix`).
    pub path: String,
    /// Optional human-readable display name.
    pub name: Option<String>,
    /// Primary target device path to mirror (and forward commands to unless `read_only`).
    pub target: String,
    /// Optional backup device path used automatically when the primary is unavailable.
    pub fallback: Option<String>,
    /// Non-empty list of proxied traits (for example `["switch@1"]` or `["temperature@1"]`).
    pub traits: Vec<String>,
    /// Optional value transform applied to proxied readings (and inverted commands).
    pub transform: wrath_adapter_helpers::proxy::ProxyTransform,
    /// When `true`, the proxy mirrors readings only and accepts no requests.
    pub read_only: bool,
}

impl ProxySection {
    /// Converts this configuration section into a Helpers adapter `ProxyConfig`.
    pub fn to_proxy_config(&self) -> wrath_adapter_helpers::proxy::ProxyConfig {
        let mut cfg = wrath_adapter_helpers::proxy::ProxyConfig::new(
            self.path.trim(),
            self.target.trim(),
            self.traits.iter().map(|t| t.trim().to_string()),
        )
        .with_transform(self.transform)
        .with_read_only(self.read_only);
        if let Some(name) = &self.name {
            cfg = cfg.with_name(name.trim());
        }
        if let Some(fallback) = &self.fallback {
            cfg = cfg.with_fallback(fallback.trim());
        }
        cfg
    }
}

/// Helpers Adapter settings: input helpers, virtual groups, utility meters,
/// aggregate sensors and virtual proxies, all mounted under one owned prefix.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HelpersSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub adapter_name: String,
    /// Subtree every helper Thing must live under.
    pub owned_prefix: String,
    /// Tolerated difference, in seconds, between a clock tick and wall-clock time.
    pub max_clock_skew_secs: i64,
    /// Input boolean helpers.
    pub input_booleans: Vec<HelperInputBoolean>,
    /// Input number helpers.
    pub input_numbers: Vec<HelperInputNumber>,
    /// Input select helpers.
    pub input_selects: Vec<HelperInputSelect>,
    /// Counter helpers.
    pub counters: Vec<HelperCounter>,
    /// Timer helpers.
    pub timers: Vec<HelperTimer>,
    /// Virtual group helpers.
    pub groups: Vec<HelperGroup>,
    /// Utility meter helpers.
    pub utility_meters: Vec<HelperUtilityMeter>,
    /// Aggregate sensor helpers.
    pub aggregates: Vec<HelperAggregate>,
    /// Virtual proxy helpers.
    pub proxies: Vec<ProxySection>,
}

impl Default for HelpersSection {
    fn default() -> Self {
        Self {
            enabled: false,
            adapter_name: "helpers".to_string(),
            owned_prefix: "/helpers".to_string(),
            max_clock_skew_secs: 300,
            input_booleans: Vec::new(),
            input_numbers: Vec::new(),
            input_selects: Vec::new(),
            counters: Vec::new(),
            timers: Vec::new(),
            groups: Vec::new(),
            utility_meters: Vec::new(),
            aggregates: Vec::new(),
            proxies: Vec::new(),
        }
    }
}

/// One Shelly Gen2/3 device.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ShellyDevice {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Device family: `"switch"`, `"light"` or `"cover"`.
    pub family: String,
    /// Local JSON-RPC origin of the device (`http://` or `https://`, no userinfo, no query).
    pub device_base_url: String,
    /// Path prefix this device owns on the Wrath tree.
    pub owned_prefix: String,
    /// Channel indices declared up front (needed for `cover@1`, which is Critical).
    pub initial_channels: Vec<u32>,
    /// Optional opaque `secret://` handle for a device credential.
    pub secret_handle: Option<String>,
    /// Clock Event glob that drives polling.
    pub clock_glob: String,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Strictly local CIDRs the device may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for ShellyDevice {
    fn default() -> Self {
        Self {
            name: String::new(),
            family: "switch".to_string(),
            device_base_url: String::new(),
            owned_prefix: String::new(),
            initial_channels: Vec::new(),
            secret_handle: None,
            clock_glob: "/adapters/clock/**".to_string(),
            request_timeout_secs: 5,
            allowed_cidrs: Vec::new(),
        }
    }
}

/// Shelly Adapter settings: one Adapter per declared device.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ShellySection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared devices.
    pub devices: Vec<ShellyDevice>,
}

/// HTTP/JSON media-player Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct MediaSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Media server origin (`https://` or a strictly local `http://`, no userinfo, no query).
    pub base_url: String,
    /// Optional opaque `secret://` handle for the media credential.
    pub secret_handle: Option<String>,
    /// Public hosts the Adapter may reach (mutually exclusive with `allowed_cidrs`).
    pub allowed_hosts: Vec<String>,
    /// Strictly local CIDRs the Adapter may reach (mutually exclusive with `allowed_hosts`).
    pub allowed_cidrs: Vec<String>,
    /// Snapshot poll period in seconds.
    pub snapshot_period_secs: u64,
    /// Player ids declared up front.
    pub initial_players: Vec<String>,
}

impl Default for MediaSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "media".to_string(),
            owned_prefix: "/media".to_string(),
            base_url: String::new(),
            secret_handle: None,
            allowed_hosts: Vec::new(),
            allowed_cidrs: Vec::new(),
            snapshot_period_secs: 30,
            initial_players: Vec::new(),
        }
    }
}

/// One Zigbee device declared before the Adapter signals readiness.
///
/// Declaring a device mounts its capability things up front, which is what a
/// safety-critical thing (`lock`, `cover`, `blind`) needs before it can emit.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ZigbeeDeclaredDevice {
    /// The bridge's friendly name for the device, exactly as Zigbee2MQTT reports it.
    pub friendly_name: String,
    /// Capabilities to mount, by key segment (`switch`, `color-temp`, `lock`, ...).
    pub capabilities: Vec<String>,
}

/// Zigbee2MQTT Adapter settings.
///
/// The Adapter is a pure codec over an MQTT connection the daemon owns: it holds
/// no credential of its own, so a broker password is an `${ENV_VAR}` placeholder
/// exactly like `mqtt.password`.
/// Coordinator mode for the Zigbee integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZigbeeMode {
    /// Connect to a Zigbee2MQTT bridge over MQTT (default).
    #[default]
    Z2m,
    /// Run Wrath's built-in native Zigbee coordinator over a local serial-over-TCP EZSP bridge,
    /// backed by the vault.
    Native,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ZigbeeSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Coordinator mode: `"z2m"` (default) or `"native"`.
    pub mode: ZigbeeMode,
    /// Local TCP address of a serial-over-TCP EZSP bridge (used in `"native"` mode,
    /// for example `127.0.0.1:6638`). Must be a loopback or home-network address.
    pub stream_addr: Option<SocketAddr>,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// MQTT topic prefix the bridge publishes under (used in `"z2m"` mode).
    pub topic_prefix: String,
    /// Broker host or IPv4 literal (used in `"z2m"` mode).
    pub host: String,
    /// Broker port (used in `"z2m"` mode).
    pub port: u16,
    /// Client identifier presented to the broker (used in `"z2m"` mode).
    pub client_id: String,
    /// Optional broker username (used in `"z2m"` mode).
    pub username: Option<String>,
    /// Optional broker password. Never a literal in the file (used in `"z2m"` mode).
    pub password: Option<String>,
    /// Strictly local CIDRs the broker may resolve to (used in `"z2m"` mode).
    pub allowed_cidrs: Vec<String>,
    /// Per-publish timeout in seconds (used in `"z2m"` mode).
    pub publish_timeout_secs: u64,
    /// Devices mounted before the Adapter signals readiness (used in `"z2m"` mode).
    pub declared_devices: Vec<ZigbeeDeclaredDevice>,
}

impl Default for ZigbeeSection {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ZigbeeMode::Z2m,
            stream_addr: None,
            name: wrath_adapter_zigbee::DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: wrath_adapter_zigbee::DEFAULT_OWNED_PREFIX.to_string(),
            topic_prefix: wrath_adapter_zigbee::DEFAULT_TOPIC_PREFIX.to_string(),
            host: String::new(),
            port: wrath_adapter_zigbee::discovery::DEFAULT_MQTT_PORT,
            client_id: "wrath-zigbee".to_string(),
            username: None,
            password: None,
            allowed_cidrs: Vec::new(),
            publish_timeout_secs: 5,
            declared_devices: Vec::new(),
        }
    }
}

impl fmt::Debug for ZigbeeSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZigbeeSection")
            .field("enabled", &self.enabled)
            .field("mode", &self.mode)
            .field("stream_addr", &self.stream_addr)
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("topic_prefix", &self.topic_prefix)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("client_id", &self.client_id)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("publish_timeout_secs", &self.publish_timeout_secs)
            .field("declared_devices", &self.declared_devices)
            .finish()
    }
}

/// One Sonos speaker the Adapter may reach.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SonosSpeaker {
    /// The speaker identifier (`RINCON_…`), which is also its thing key segment.
    pub id: String,
    /// The speaker's host: loopback, an RFC 1918 literal, or a single-label / `.local` name.
    pub host: String,
    /// The speaker's UPnP port.
    pub port: u16,
}

impl Default for SonosSpeaker {
    fn default() -> Self {
        Self {
            id: String::new(),
            host: String::new(),
            port: wrath_adapter_sonos::DEFAULT_SONOS_PORT,
        }
    }
}

/// Sonos UPnP/SOAP Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SonosSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// The speakers this Adapter talks to.
    pub speakers: Vec<SonosSpeaker>,
    /// Whether to subscribe to GENA event pushes as well as polling.
    pub subscribe_events: bool,
    /// `host:port` the GENA callback listener binds to; port `0` picks an ephemeral port.
    pub callback_bind: String,
    /// The local address advertised to speakers in the `CALLBACK` header.
    pub callback_host: String,
    /// Interval between poll rounds in seconds.
    pub poll_interval_secs: u64,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Extra hosts an announcement or `play_uri` URI may name beyond local ones.
    pub allowed_uri_hosts: Vec<String>,
    /// Strictly local CIDRs the speakers may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for SonosSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: wrath_adapter_sonos::DEFAULT_NAME.to_string(),
            owned_prefix: wrath_adapter_sonos::DEFAULT_OWNED_PREFIX.to_string(),
            speakers: Vec::new(),
            subscribe_events: false,
            callback_bind: "0.0.0.0:0".to_string(),
            callback_host: "127.0.0.1".to_string(),
            poll_interval_secs: 30,
            request_timeout_secs: 5,
            allowed_uri_hosts: Vec::new(),
            allowed_cidrs: wrath_adapter_sonos::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

/// One TP-Link Kasa or Tapo device.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct TplinkDevice {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Local protocol: `"kasa"` (XOR-framed JSON on 9999) or `"klap"` (HTTP on 80).
    pub transport: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device port; `0` means the transport's default port.
    pub port: u16,
    /// Path prefix this device owns on the Wrath tree.
    pub owned_prefix: String,
    /// Optional family override: `"plug"`, `"outlet"`, `"dimmer"` or `"bulb"`.
    pub family: Option<String>,
    /// What the person entered the device as: `"plug"`, `"dimmer"`, `"bulb"` or `"strip"`. It
    /// is listed as that before it answers, and says so when it answers as something else.
    pub kind: Option<String>,
    /// Optional unit a KLAP energy reading arrives in: `"milliwatts"` or `"watts"`.
    pub power_unit: Option<String>,
    /// Whether the legacy Kasa transport uses headerless UDP datagrams instead of TCP frames.
    pub kasa_udp: bool,
    /// Transition duration sent with dimming and colour commands, in milliseconds.
    pub transition_ms: u32,
    /// Optional opaque `secret://` handle holding the KLAP credential.
    pub secret_handle: Option<String>,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-exchange timeout in seconds.
    pub request_timeout_secs: u64,
    /// Strictly local CIDRs the device may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for TplinkDevice {
    fn default() -> Self {
        Self {
            name: String::new(),
            transport: "kasa".to_string(),
            host: String::new(),
            port: 0,
            owned_prefix: String::new(),
            family: None,
            kind: None,
            power_unit: None,
            kasa_udp: false,
            transition_ms: 0,
            secret_handle: None,
            poll_interval_secs: 15,
            request_timeout_secs: 5,
            allowed_cidrs: Vec::new(),
        }
    }
}

/// TP-Link Kasa / Tapo Adapter settings: one Adapter per declared device.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct TplinkSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared devices.
    pub devices: Vec<TplinkDevice>,
}

/// One WLED controller.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct WledDevice {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Device origin (`http://` or `https://`, no userinfo, no query, no path).
    pub device_base_url: String,
    /// Path prefix this device owns on the Wrath tree.
    pub owned_prefix: String,
    /// Segment ids mounted before the Adapter signals readiness.
    pub initial_segments: Vec<u32>,
    /// Whether the WebSocket push channel is used.
    pub websocket: bool,
    /// Cadence of the fallback poll when the push channel is disabled, in seconds.
    pub poll_interval_secs: u64,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// TCP connect and WebSocket handshake timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Strictly local CIDRs the device may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for WledDevice {
    fn default() -> Self {
        Self {
            name: String::new(),
            device_base_url: String::new(),
            owned_prefix: String::new(),
            initial_segments: Vec::new(),
            websocket: true,
            poll_interval_secs: 30,
            request_timeout_secs: 5,
            connect_timeout_secs: 5,
            allowed_cidrs: Vec::new(),
        }
    }
}

/// WLED Adapter settings: one Adapter per declared controller.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct WledSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared controllers.
    pub devices: Vec<WledDevice>,
}

/// LIFX LAN UDP Adapter settings.
///
/// LIFX needs no account and no credential: a device answers any host on the
/// same link, so this section declares no secret field at all.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct LifxSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// `host:port` the UDP socket binds to; port `0` picks an ephemeral port.
    pub bind_addr: String,
    /// `host:port` destination of the discovery probe.
    pub broadcast_addr: String,
    /// Extra unicast `host:port` destinations probed in addition to the broadcast.
    pub static_targets: Vec<String>,
    /// Lights the person entered, each listed from the start under `<owned_prefix>/<id>`,
    /// before it answers, and asked directly at its address.
    pub lights: Vec<LifxLight>,
    /// Transition duration requested for colour and power changes, in milliseconds.
    pub transition_ms: u32,
    /// Interval between discovery broadcasts in seconds.
    pub discovery_interval_secs: u64,
    /// Interval between state refreshes in seconds.
    pub poll_interval_secs: u64,
    /// How long a command waits for its reply before it is retried, in milliseconds.
    pub request_timeout_ms: u64,
    /// How long startup waits for the first device before reporting readiness, in seconds.
    pub discovery_wait_secs: u64,
    /// Extra sends of a command before it is declared failed.
    pub max_retries: u8,
    /// Strictly local CIDRs declared as the Adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
}

/// One LIFX light the person entered.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct LifxLight {
    /// The id the light is kept by: the last segment of its path.
    pub id: String,
    /// Its `address:port`, a local address literal.
    pub target: String,
}

impl Default for LifxSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "lifx".to_string(),
            owned_prefix: "/lifx".to_string(),
            bind_addr: wrath_adapter_lifx::DEFAULT_BIND_ADDR.to_string(),
            broadcast_addr: wrath_adapter_lifx::DEFAULT_BROADCAST_ADDR.to_string(),
            static_targets: Vec::new(),
            lights: Vec::new(),
            transition_ms: wrath_adapter_lifx::DEFAULT_TRANSITION_MS,
            discovery_interval_secs: 30,
            poll_interval_secs: 15,
            request_timeout_ms: 750,
            discovery_wait_secs: 2,
            max_retries: wrath_adapter_lifx::DEFAULT_MAX_RETRIES,
            allowed_cidrs: wrath_adapter_lifx::DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

/// One Apple TV the Adapter may reach.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AppleTvDevice {
    /// The device identifier, which is also its thing key segment.
    pub id: String,
    /// The device's host: loopback, an RFC 1918 literal, or a local name.
    pub host: String,
    /// The AirPlay HTTP port.
    pub airplay_port: u16,
    /// The Companion Link TCP port.
    pub companion_port: u16,
    /// Optional opaque `secret://` handle holding this device's pairing credential.
    ///
    /// A device that names no handle is never sent a control frame: the Adapter treats an
    /// unpaired device as read-only.
    pub secret_handle: Option<String>,
}

impl Default for AppleTvDevice {
    fn default() -> Self {
        Self {
            id: String::new(),
            host: String::new(),
            airplay_port: wrath_adapter_appletv::DEFAULT_AIRPLAY_PORT,
            companion_port: wrath_adapter_appletv::DEFAULT_COMPANION_PORT,
            secret_handle: None,
        }
    }
}

/// Apple TV / AirPlay 2 Adapter settings: one Adapter for every declared device.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AppleTvSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// The Apple TVs this Adapter talks to.
    pub devices: Vec<AppleTvDevice>,
    /// Interval between poll rounds in seconds.
    pub poll_interval_secs: u64,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// How long one Companion Link exchange is read for, in milliseconds.
    pub companion_read_window_ms: u64,
    /// The AirPlay session identifier this deployment sends.
    pub session_id: String,
    /// Strictly local CIDRs the devices may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for AppleTvSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: wrath_adapter_appletv::DEFAULT_NAME.to_string(),
            owned_prefix: wrath_adapter_appletv::DEFAULT_OWNED_PREFIX.to_string(),
            devices: Vec::new(),
            poll_interval_secs: wrath_adapter_appletv::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_appletv::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            companion_read_window_ms: u64::try_from(
                wrath_adapter_appletv::DEFAULT_COMPANION_READ_WINDOW.as_millis(),
            )
            .unwrap_or(250),
            session_id: wrath_adapter_appletv::DEFAULT_SESSION_ID.to_string(),
            allowed_cidrs: wrath_adapter_appletv::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for AppleTvSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleTvSection")
            .field("enabled", &self.enabled)
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("devices", &self.devices)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("companion_read_window_ms", &self.companion_read_window_ms)
            .field("session_id", &self.session_id)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// One Google Cast receiver the Adapter may reach.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct CastReceiver {
    /// The device identifier, which is also its thing key segment.
    pub id: String,
    /// The receiver's host: loopback, an RFC 1918 literal, or a local name.
    pub host: String,
    /// The CastV2 port.
    pub port: u16,
    /// Whether the connection is plaintext, which is only ever accepted for a loopback host.
    pub plaintext: bool,
    /// Optional name a TLS certificate is expected to carry, when it differs from the host.
    pub server_name: Option<String>,
    /// Optional PEM certificate pinned as the only TLS trust anchor for this receiver.
    pub pinned_cert_pem: Option<String>,
}

impl Default for CastReceiver {
    fn default() -> Self {
        Self {
            id: String::new(),
            host: String::new(),
            port: wrath_adapter_cast::DEFAULT_CAST_PORT,
            plaintext: false,
            server_name: None,
            pinned_cert_pem: None,
        }
    }
}

/// Google Cast (CastV2) Adapter settings: one Adapter for every declared receiver.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct CastSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// The sender identity this Adapter signs its messages with.
    pub sender_id: String,
    /// The receivers this Adapter talks to.
    pub receivers: Vec<CastReceiver>,
    /// Interval between heartbeats in milliseconds.
    pub heartbeat_interval_ms: u64,
    /// Connect and handshake timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Backoff before the first reconnect in milliseconds.
    pub initial_backoff_ms: u64,
    /// Longest backoff between reconnect attempts in seconds.
    pub max_backoff_secs: u64,
    /// Extra hosts an announcement or `load` URI may name beyond local ones.
    pub allowed_uri_hosts: Vec<String>,
    /// Strictly local CIDRs the receivers may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for CastSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: wrath_adapter_cast::DEFAULT_NAME.to_string(),
            owned_prefix: wrath_adapter_cast::DEFAULT_OWNED_PREFIX.to_string(),
            sender_id: wrath_adapter_cast::DEFAULT_SENDER_ID.to_string(),
            receivers: Vec::new(),
            heartbeat_interval_ms: u64::try_from(
                wrath_adapter_cast::DEFAULT_HEARTBEAT_INTERVAL.as_millis(),
            )
            .unwrap_or(5_000),
            connect_timeout_secs: wrath_adapter_cast::DEFAULT_CONNECT_TIMEOUT.as_secs(),
            initial_backoff_ms: u64::try_from(
                wrath_adapter_cast::DEFAULT_INITIAL_BACKOFF.as_millis(),
            )
            .unwrap_or(250),
            max_backoff_secs: wrath_adapter_cast::DEFAULT_MAX_BACKOFF.as_secs(),
            allowed_uri_hosts: Vec::new(),
            allowed_cidrs: wrath_adapter_cast::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

/// One UniFi Network client tracked as one person's presence.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct UnifiTrackedClient {
    /// The client MAC address, in any spelling the Adapter's parser accepts.
    pub mac: String,
    /// The person slug the presence Thing is mounted under.
    pub person: String,
}

/// Read-only UniFi OS Network & Protect Adapter settings.
///
/// The Adapter accepts no Request at all, so this section is safe under
/// [`SafetyProfile::SideBySideReadonly`]. It does need a credential, which is an opaque
/// `secret://` handle resolved through the Vault.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct UnifiSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Console host: a local address literal or a `.local` name, never a port.
    pub console_host: String,
    /// Console port.
    pub console_port: u16,
    /// UniFi Network site name.
    pub site: String,
    /// Whether the self-hosted Network API shape without the UniFi OS proxy prefix is used.
    pub legacy_network_api: bool,
    /// Poll local UniFi OS integration v1 resources using an API key.
    pub integration_api: bool,
    /// Whether the Network client table is polled.
    pub network: bool,
    /// Whether Protect bootstrap and the updates socket are used.
    pub protect: bool,
    /// The clients whose presence is tracked.
    pub tracked_clients: Vec<UnifiTrackedClient>,
    /// How the credential is presented: `"api_key"`, `"session_cookie"` or `"bearer"`.
    pub auth_kind: String,
    /// Opaque `secret://` handle holding the console credential. Required when enabled.
    pub secret_handle: Option<String>,
    /// How long a client must stay visible before it counts as home, in milliseconds.
    pub join_confirm_ms: u64,
    /// How long a client must be missing before it counts as away, in milliseconds.
    pub leave_after_ms: u64,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// How long startup waits for a valid primary console response, in seconds.
    pub startup_wait_secs: u64,
    /// Cap on one response body, in bytes.
    pub max_response_bytes: usize,
    /// Optional PEM certificate(s) pinned as the only TLS trust anchor.
    pub pinned_ca_pem: Option<String>,
    /// Optional name to verify the console certificate against instead of the host.
    pub tls_server_name: Option<String>,
    /// Whether cleartext is permitted, which is only ever accepted for a loopback console.
    pub allow_cleartext_loopback: bool,
    /// No longer read: whether camera detections and doorbell rings are kept in history is
    /// one rule for the hub, `[daemon] keep_camera_events`. Still accepted so an older file
    /// loads.
    pub ephemeral_analytics: bool,
    /// Opt-in client action frames sent after the updates socket opens.
    pub subscribe_items: Vec<String>,
    /// Strictly local CIDRs declared as the Adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
}

impl Default for UnifiSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: wrath_adapter_unifi::DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: wrath_adapter_unifi::DEFAULT_OWNED_PREFIX.to_string(),
            console_host: String::new(),
            console_port: wrath_adapter_unifi::UNIFI_DEFAULT_HTTPS_PORT,
            site: wrath_adapter_unifi::DEFAULT_SITE.to_string(),
            legacy_network_api: false,
            integration_api: false,
            network: true,
            protect: true,
            tracked_clients: Vec::new(),
            auth_kind: "api_key".to_string(),
            secret_handle: None,
            join_confirm_ms: u64::try_from(wrath_adapter_unifi::DEFAULT_JOIN_CONFIRM_MS.max(0))
                .unwrap_or(0),
            leave_after_ms: u64::try_from(wrath_adapter_unifi::DEFAULT_LEAVE_AFTER_MS.max(0))
                .unwrap_or(0),
            poll_interval_secs: wrath_adapter_unifi::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_unifi::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            connect_timeout_secs: wrath_adapter_unifi::DEFAULT_CONNECT_TIMEOUT.as_secs(),
            startup_wait_secs: wrath_adapter_unifi::DEFAULT_STARTUP_WAIT.as_secs(),
            max_response_bytes: wrath_adapter_unifi::DEFAULT_MAX_RESPONSE_BYTES,
            pinned_ca_pem: None,
            tls_server_name: None,
            allow_cleartext_loopback: false,
            ephemeral_analytics: false,
            subscribe_items: Vec::new(),
            allowed_cidrs: wrath_adapter_unifi::DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for UnifiSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiSection")
            .field("enabled", &self.enabled)
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("console_host", &self.console_host)
            .field("console_port", &self.console_port)
            .field("site", &self.site)
            .field("legacy_network_api", &self.legacy_network_api)
            .field("integration_api", &self.integration_api)
            .field("network", &self.network)
            .field("protect", &self.protect)
            .field("tracked_clients", &self.tracked_clients)
            .field("auth_kind", &self.auth_kind)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("join_confirm_ms", &self.join_confirm_ms)
            .field("leave_after_ms", &self.leave_after_ms)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("startup_wait_secs", &self.startup_wait_secs)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("pinned_ca_pem", &self.pinned_ca_pem)
            .field("tls_server_name", &self.tls_server_name)
            .field("allow_cleartext_loopback", &self.allow_cleartext_loopback)
            .field("ephemeral_analytics", &self.ephemeral_analytics)
            .field("subscribe_items", &self.subscribe_items)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Passive Bluetooth Low Energy sensor decoder Adapter settings.
///
/// The Adapter declares no egress and no secret: it decodes advertisements that were already
/// broadcast, so it is safe under [`SafetyProfile::SideBySideReadonly`]. It owns no radio, so
/// the daemon reads advertisements from the bus under `bus_source_glob`.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct BleSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Glob a bus advertisement source publishes under, or `None` to read no bus feed.
    pub bus_source_glob: Option<String>,
    /// Whether a frame whose retransmission token repeats the previous one is dropped whole.
    pub dedup_retransmissions: bool,
    /// Hardware capability specs to declare, for a host that wires a local radio scanner.
    pub hardware_capabilities: Vec<String>,
}

impl Default for BleSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: wrath_adapter_ble::DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: wrath_adapter_ble::DEFAULT_OWNED_PREFIX.to_string(),
            bus_source_glob: Some(wrath_adapter_ble::DEFAULT_BUS_SOURCE_GLOB.to_string()),
            dedup_retransmissions: true,
            hardware_capabilities: Vec::new(),
        }
    }
}

/// One television the Adapter may reach.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct TvTelevision {
    /// The television identifier, which is also its thing key segment.
    pub id: String,
    /// Which protocol family it speaks: `webos`, `tizen`, `bravia` or `roku`.
    pub dialect: String,
    /// The television's host: loopback, an RFC 1918 literal, or a local name.
    pub host: String,
    /// The port its dialect is reached on; `0` means the dialect's default port.
    pub port: u16,
    /// Whether the WebSocket channel is TLS-protected, where the dialect has a TLS port.
    pub secure: bool,
    /// Optional hardware address a Wake-on-LAN magic packet is sent to.
    pub mac: Option<String>,
    /// Optional name the household gave the television.
    pub friendly_name: Option<String>,
    /// Optional opaque `secret://` handle holding this television's pairing credential.
    pub secret_handle: Option<String>,
    /// Optional opaque `secret://` handle holding the TLS bundle a secure Vidaa television needs.
    pub tls_secret_handle: Option<String>,
}

/// Smart TV Adapter settings: one Adapter for every declared television.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct TvSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// The televisions this Adapter talks to.
    pub televisions: Vec<TvTelevision>,
    /// Interval between poll rounds in seconds.
    pub poll_interval_secs: u64,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Where a Wake-on-LAN magic packet is sent.
    pub broadcast_host: String,
    /// Which UDP port a magic packet is sent to.
    pub broadcast_port: u16,
    /// Strictly local CIDRs the televisions may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for TvSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: wrath_adapter_tv::DEFAULT_NAME.to_string(),
            owned_prefix: wrath_adapter_tv::DEFAULT_OWNED_PREFIX.to_string(),
            televisions: Vec::new(),
            poll_interval_secs: wrath_adapter_tv::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_tv::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            broadcast_host: wrath_adapter_tv::LIMITED_BROADCAST_HOST.to_string(),
            broadcast_port: wrath_adapter_tv::DEFAULT_BROADCAST_PORT,
            allowed_cidrs: wrath_adapter_tv::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for TvSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TvSection")
            .field("enabled", &self.enabled)
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("televisions", &self.televisions)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("broadcast_host", &self.broadcast_host)
            .field("broadcast_port", &self.broadcast_port)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Read-only calendar Adapter settings (`.ics` / CalDAV feed).
///
/// The Adapter accepts no command schema at all, so it is safe under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct CalendarSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Feed origin (`https://` or a strictly local `http://`, no userinfo, no query).
    pub api_base_url: String,
    /// Feed path relative to `api_base_url`.
    pub feed_path: String,
    /// Optional opaque `secret://` handle for a CalDAV credential.
    pub secret_handle: Option<String>,
    /// Public hosts the Adapter may reach (mutually exclusive with `allowed_cidrs`).
    pub allowed_hosts: Vec<String>,
    /// Strictly local CIDRs the Adapter may reach (mutually exclusive with `allowed_hosts`).
    pub allowed_cidrs: Vec<String>,
    /// Clock Event glob that drives polling.
    pub clock_glob: String,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
}

impl Default for CalendarSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "calendar".to_string(),
            owned_prefix: "/calendar".to_string(),
            api_base_url: String::new(),
            feed_path: "/calendar.ics".to_string(),
            secret_handle: None,
            allowed_hosts: Vec::new(),
            allowed_cidrs: Vec::new(),
            clock_glob: "/adapters/clock/**".to_string(),
            request_timeout_secs: 10,
        }
    }
}

/// One ONVIF/RTSP camera.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct CameraDevice {
    /// Name this camera's Adapter runs as (`/adapters/<name>`), for example `camera-porch`.
    /// One camera may leave it out and keeps the name `wrath-adapter-camera`; every other
    /// camera needs its own, unique across the hub.
    pub name: Option<String>,
    /// Absolute Thing path of this camera (2 to 16 segments).
    pub path: String,
    /// Media-proxy source id (`[A-Za-z0-9_-]{1,64}`).
    pub source_id: String,
    /// Loopback origin a `wrath-media-proxy` instance serves offers from.
    pub proxy_base: String,
    /// ONVIF device-service URL (`http`/`https`, no userinfo, no query).
    pub device_service_url: String,
    /// Optional ONVIF username. Must be paired with `password`.
    pub username: Option<String>,
    /// Optional ONVIF password. Must be an `${ENV_VAR}` placeholder.
    #[serde(skip_serializing)]
    pub password: Option<String>,
    /// Opaque `secret://` handle declaring the direct local credential. Required
    /// whenever a username and password are configured.
    pub secret_handle: Option<String>,
    /// Optional ONVIF media profile token.
    pub profile_token: Option<String>,
    /// Optional loopback/local bridge URL that turns RTSP into HTTP for the proxy.
    pub stream_bridge_url: Option<String>,
    /// Whether to probe the RTSP endpoint for stream options.
    pub rtsp_probe: bool,
    /// Event poll interval in milliseconds.
    pub poll_interval_ms: u64,
    /// Startup probe timeout in seconds.
    pub startup_timeout_secs: u64,
    /// Default stream-offer lifetime in seconds.
    pub offer_ttl_secs: u64,
    /// Maximum number of live stream offers.
    pub max_offers: usize,
    /// Maximum number of live stream offers per principal.
    pub max_offers_per_principal: usize,
    /// Strictly local CIDRs the camera and its bridge may be reached on.
    pub allowed_cidrs: Vec<String>,
    /// No longer read: whether camera detections and doorbell rings are kept in history is
    /// one rule for the hub, `[daemon] keep_camera_events`. Still accepted so an older file
    /// loads.
    pub ephemeral_analytics: bool,
}

impl Default for CameraDevice {
    fn default() -> Self {
        Self {
            name: None,
            path: String::new(),
            source_id: String::new(),
            proxy_base: String::new(),
            device_service_url: String::new(),
            username: None,
            password: None,
            secret_handle: None,
            profile_token: None,
            stream_bridge_url: None,
            rtsp_probe: false,
            poll_interval_ms: 5_000,
            startup_timeout_secs: 45,
            offer_ttl_secs: 60,
            max_offers: 32,
            max_offers_per_principal: 4,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            ephemeral_analytics: true,
        }
    }
}

impl fmt::Debug for CameraDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CameraDevice")
            .field("name", &self.name)
            .field("path", &self.path)
            .field("source_id", &self.source_id)
            .field("proxy_base", &self.proxy_base)
            .field("device_service_url", &self.device_service_url)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("secret_handle", &self.secret_handle)
            .field("profile_token", &self.profile_token)
            .field("stream_bridge_url", &self.stream_bridge_url)
            .field("rtsp_probe", &self.rtsp_probe)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("startup_timeout_secs", &self.startup_timeout_secs)
            .field("offer_ttl_secs", &self.offer_ttl_secs)
            .field("max_offers", &self.max_offers)
            .field("max_offers_per_principal", &self.max_offers_per_principal)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("ephemeral_analytics", &self.ephemeral_analytics)
            .finish()
    }
}

impl CameraDevice {
    /// Name of the Adapter this camera runs as: its own `name`, or `wrath-adapter-camera`
    /// for the one camera that has none.
    pub fn adapter_name(&self) -> &str {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(wrath_adapter_camera::adapter::ADAPTER_NAME)
    }
}

/// Camera Adapter settings: any number of cameras, each running as its own Adapter.
///
/// One camera may go without a `name` and runs as `/adapters/wrath-adapter-camera`, as a
/// single camera always has; every other camera names its own Adapter.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct CameraSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Declared cameras.
    pub cameras: Vec<CameraDevice>,
}

/// One voice satellite (stage 1 of the voice pipeline).
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct VoiceSatelliteEntry {
    /// Absolute Thing path of this satellite.
    pub path: String,
    /// Room slug (`[a-z0-9_-]{1,64}`).
    pub room: String,
    /// Wake word label.
    pub wake_word: String,
    /// Captured-clip lifetime in seconds.
    pub clip_ttl_secs: u64,
    /// Maximum number of retained clips.
    pub max_clips: usize,
    /// Maximum bytes per retained clip.
    pub max_clip_bytes: usize,
    /// Minimum interval between wakes in milliseconds.
    pub min_wake_interval_ms: u64,
}

impl Default for VoiceSatelliteEntry {
    fn default() -> Self {
        Self {
            path: String::new(),
            room: String::new(),
            wake_word: String::new(),
            clip_ttl_secs: 30,
            max_clips: 8,
            max_clip_bytes: 4 * 1024 * 1024,
            min_wake_interval_ms: 250,
        }
    }
}

/// Speech-to-text stage settings (stage 2).
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct VoiceSttSection {
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Glob the Adapter observes `voice.wake@1` on.
    pub subscribe_glob: String,
    /// Local speech-server endpoint (`http`/`https`, no userinfo, no query).
    pub endpoint: String,
    /// Opt in to the separately granted non-ephemeral retained transcript.
    pub retain_transcripts: bool,
    /// Per-clip transcription timeout in seconds.
    pub timeout_secs: u64,
    /// Optional model label sent to the speech server.
    pub model: Option<String>,
    /// Optional language label sent to the speech server.
    pub language: Option<String>,
    /// Must stay empty: a speech endpoint may only be reached over strictly local
    /// CIDRs, so room audio can never leave the house.
    pub allowed_hosts: Vec<String>,
    /// Strictly local CIDRs the speech endpoint may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for VoiceSttSection {
    fn default() -> Self {
        Self {
            owned_prefix: "/voice/stt".to_string(),
            subscribe_glob: "/voice/**".to_string(),
            endpoint: String::new(),
            retain_transcripts: false,
            timeout_secs: 15,
            model: None,
            language: None,
            allowed_hosts: Vec::new(),
            allowed_cidrs: Vec::new(),
        }
    }
}

/// One local intent target (stage 3).
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct VoiceIntentTargetEntry {
    /// Absolute path of the target Thing.
    pub path: String,
    /// Target kind: `"switch"`, `"brightness"`, `"cover"`, `"lock"` or `"state"`.
    pub kind: String,
    /// Spoken aliases for this target.
    pub aliases: Vec<String>,
    /// Request schema sent to the target (`name@major`).
    pub request_schema: String,
    /// Declared safety class: `"standard"` or `"critical"`.
    pub safety: String,
}

/// Local intent matcher stage settings (stage 3).
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct VoiceIntentSection {
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Glob the Adapter observes `voice.transcript@1` on.
    pub subscribe_glob: String,
    /// Glob the Adapter emits `voice.intent@1` on.
    pub emit_glob: String,
    /// Targets the offline matcher may resolve an utterance to.
    pub targets: Vec<VoiceIntentTargetEntry>,
    /// Policy for Critical targets: `"refuse"` (default) or `"ask"`.
    pub critical_policy: String,
    /// Deadline applied to an actuation request in milliseconds.
    pub request_deadline_ms: u64,
    /// Allow read-only queries from an unverified speaker.
    pub allow_unverified_queries: bool,
}

impl Default for VoiceIntentSection {
    fn default() -> Self {
        Self {
            owned_prefix: "/voice/intent".to_string(),
            subscribe_glob: "/voice/**".to_string(),
            emit_glob: "/voice/**".to_string(),
            targets: Vec::new(),
            critical_policy: "refuse".to_string(),
            request_deadline_ms: 5_000,
            allow_unverified_queries: false,
        }
    }
}

/// Text-to-speech stage settings (stage 4).
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct VoiceTtsSection {
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Glob the Adapter observes `voice.intent@1` on.
    pub subscribe_glob: String,
    /// Glob the Adapter emits `voice.reply@1` on.
    pub emit_glob: String,
    /// Local speech-server endpoint (`http`/`https`, no userinfo, no query).
    pub endpoint: String,
    /// Optional voice label (`[A-Za-z0-9_.-]{1,64}`).
    pub voice: Option<String>,
    /// Per-utterance synthesis timeout in seconds.
    pub timeout_secs: u64,
    /// Maximum number of retained reply clips.
    pub max_clips: usize,
    /// Maximum bytes per retained reply clip.
    pub max_clip_bytes: usize,
    /// Must stay empty: a speech endpoint may only be reached over strictly local
    /// CIDRs, so synthesised replies can never leave the house.
    pub allowed_hosts: Vec<String>,
    /// Strictly local CIDRs the speech endpoint may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for VoiceTtsSection {
    fn default() -> Self {
        Self {
            owned_prefix: "/voice/tts".to_string(),
            subscribe_glob: "/voice/**".to_string(),
            emit_glob: "/voice/**".to_string(),
            endpoint: String::new(),
            voice: None,
            timeout_secs: 15,
            max_clips: 8,
            max_clip_bytes: 4 * 1024 * 1024,
            allowed_hosts: Vec::new(),
            allowed_cidrs: Vec::new(),
        }
    }
}

/// Four-stage voice pipeline settings: satellite, speech-to-text, local intent
/// matcher and text-to-speech.
///
/// The intent stage submits `Request` events to its configured targets, so the
/// whole pipeline is refused under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct VoiceSection {
    /// Whether the pipeline is started.
    pub enabled: bool,
    /// Declared satellites (stage 1).
    pub satellites: Vec<VoiceSatelliteEntry>,
    /// Speech-to-text stage (stage 2). Required when enabled.
    pub stt: Option<VoiceSttSection>,
    /// Local intent stage (stage 3). Required when enabled.
    pub intent: Option<VoiceIntentSection>,
    /// Text-to-speech stage (stage 4). Required when enabled.
    pub tts: Option<VoiceTtsSection>,
}

/// One Tuya device on the local LAN.
///
/// The device's local key is its only secret and it is mandatory: the Adapter cannot be built
/// without one, so `secret_handle` must name an opaque `secret://` Vault reference.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct TuyaDevice {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this device owns on the Wrath tree.
    pub owned_prefix: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device port; `0` means the protocol's default port (6668).
    pub port: u16,
    /// Which local protocol revision the device speaks: `"3.3"`, `"3.4"` or `"3.5"`.
    pub version: String,
    /// Optional device identifier request documents carry.
    pub device_id: Option<String>,
    /// Optional `uid` member request documents carry.
    pub uid: Option<String>,
    /// Opaque `secret://` handle holding the device's local key. Required when enabled.
    pub secret_handle: Option<String>,
    /// Data-point to Wrath mapping, as the JSON document `DpMap::from_json` reads.
    pub dp_map: String,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// Interval between heartbeats on an open connection in seconds.
    pub heartbeat_interval_secs: u64,
    /// Per-exchange timeout in seconds.
    pub request_timeout_secs: u64,
    /// Strictly local CIDRs the device may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for TuyaDevice {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            host: String::new(),
            port: 0,
            version: "3.3".to_string(),
            device_id: None,
            uid: None,
            secret_handle: None,
            dp_map: String::new(),
            poll_interval_secs: wrath_adapter_tuya::DEFAULT_POLL_INTERVAL.as_secs(),
            heartbeat_interval_secs: wrath_adapter_tuya::DEFAULT_HEARTBEAT_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_tuya::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            allowed_cidrs: wrath_adapter_tuya::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for TuyaDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuyaDevice")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("version", &self.version)
            .field("device_id", &self.device_id)
            .field("uid", &self.uid)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("dp_map", &self.dp_map)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Tuya local LAN Adapter settings: one Adapter per declared device.
///
/// A device mapping can bind a `blind@1` surface, which actuates a physical barrier, and
/// `switch@1`, `outlet@1`, `brightness@1`, `color@1`, `color_temp@1` and `fan@1` all accept
/// Requests, so this section is refused under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct TuyaSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared devices.
    pub devices: Vec<TuyaDevice>,
}

/// One Frigate NVR or Reolink camera channel.
///
/// The Adapter accepts no Request at all, so this section is safe under
/// [`SafetyProfile::SideBySideReadonly`]. A credential is optional: Frigate's internal port is
/// unauthenticated and a Reolink unit without a web password needs none.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FrigateSource {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this source owns on the Wrath tree.
    pub owned_prefix: String,
    /// Which device family is addressed: `"frigate"` or `"reolink"`.
    pub backend: String,
    /// Device host: a local address literal or a `.local` name, never a port.
    pub host: String,
    /// Device port; `0` means the backend's default port.
    pub port: u16,
    /// Reolink channel index; ignored for Frigate.
    pub channel: u32,
    /// Camera ids to track; empty means every camera the source names.
    pub camera_allowlist: Vec<String>,
    /// The MQTT topic prefix Frigate publishes under.
    pub topic_prefix: String,
    /// Optional opaque `secret://` handle holding this source's credential.
    pub secret_handle: Option<String>,
    /// How far back an event poll looks, in seconds.
    pub event_lookback_secs: u64,
    /// How many events one poll asks for.
    pub max_events_per_poll: u32,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// How long startup waits for the first Thing, in seconds.
    pub startup_wait_secs: u64,
    /// Connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Cap on one response body, in bytes.
    pub max_response_bytes: usize,
    /// No longer read: whether camera detections and doorbell rings are kept in history is
    /// one rule for the hub, `[daemon] keep_camera_events`. Still accepted so an older file
    /// loads.
    pub ephemeral_analytics: bool,
    /// Strictly local CIDRs the source may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for FrigateSource {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            backend: "frigate".to_string(),
            host: String::new(),
            port: 0,
            channel: 0,
            camera_allowlist: Vec::new(),
            topic_prefix: wrath_adapter_frigate::DEFAULT_TOPIC_PREFIX.to_string(),
            secret_handle: None,
            event_lookback_secs: 60,
            max_events_per_poll: wrath_adapter_frigate::DEFAULT_MAX_EVENTS_PER_POLL,
            poll_interval_secs: wrath_adapter_frigate::DEFAULT_POLL_INTERVAL.as_secs(),
            startup_wait_secs: wrath_adapter_frigate::DEFAULT_STARTUP_WAIT.as_secs(),
            connect_timeout_secs: wrath_adapter_frigate::DEFAULT_CONNECT_TIMEOUT.as_secs(),
            request_timeout_secs: wrath_adapter_frigate::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            max_response_bytes: wrath_adapter_frigate::DEFAULT_MAX_RESPONSE_BYTES,
            ephemeral_analytics: false,
            allowed_cidrs: wrath_adapter_frigate::DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for FrigateSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrigateSource")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("backend", &self.backend)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("channel", &self.channel)
            .field("camera_allowlist", &self.camera_allowlist)
            .field("topic_prefix", &self.topic_prefix)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("event_lookback_secs", &self.event_lookback_secs)
            .field("max_events_per_poll", &self.max_events_per_poll)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("startup_wait_secs", &self.startup_wait_secs)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("ephemeral_analytics", &self.ephemeral_analytics)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Read-only Frigate NVR and Reolink camera Adapter settings: one Adapter per declared source.
///
/// The Adapter accepts no Request, exposes no actuator and never carries video or an image, so
/// this section is safe under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct FrigateSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared sources.
    pub sources: Vec<FrigateSource>,
}

/// One solar gateway, inverter or smart meter.
///
/// The Adapter is read-only, so this section is safe under
/// [`SafetyProfile::SideBySideReadonly`]. A bearer token is optional: only the Envoy dialect
/// authenticates, and only when the gateway is configured to.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SolarDevice {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this device owns on the Wrath tree.
    pub owned_prefix: String,
    /// Which local protocol the device speaks: `"envoy"`, `"sunspec"` or `"dsmr"`.
    pub dialect: String,
    /// DSMR reader connection: a TCP bridge or an exact topic on the configured MQTT broker.
    pub transport: String,
    /// Raw meter telegram topic for MQTT.
    pub topic: Option<String>,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device port; `0` means the dialect's default port.
    pub port: u16,
    /// URL scheme for the Envoy dialect: `"http"` or `"https"`.
    pub scheme: String,
    /// SunSpec base register address.
    pub sunspec_base: u16,
    /// Modbus unit id.
    pub unit_id: u8,
    /// How a SunSpec meter's signed real power is read: `"grid"`, `"production"` or
    /// `"consumption"`.
    pub meter_role: String,
    /// Optional opaque `secret://` handle holding the Envoy bearer token.
    pub secret_handle: Option<String>,
    /// Optional PEM certificate(s) pinned as the only TLS trust anchor.
    pub pinned_ca_pem: Option<String>,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-exchange timeout in seconds.
    pub request_timeout_secs: u64,
    /// Strictly local CIDRs the device may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for SolarDevice {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            dialect: "envoy".to_string(),
            transport: "tcp".to_string(),
            topic: None,
            host: String::new(),
            port: 0,
            scheme: "https".to_string(),
            sunspec_base: wrath_adapter_solar::DEFAULT_SUNSPEC_BASE,
            unit_id: wrath_adapter_solar::DEFAULT_MODBUS_UNIT_ID,
            meter_role: "grid".to_string(),
            secret_handle: None,
            pinned_ca_pem: None,
            poll_interval_secs: wrath_adapter_solar::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_solar::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            allowed_cidrs: wrath_adapter_solar::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for SolarDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SolarDevice")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("dialect", &self.dialect)
            .field("transport", &self.transport)
            .field("topic", &self.topic)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("scheme", &self.scheme)
            .field("sunspec_base", &self.sunspec_base)
            .field("unit_id", &self.unit_id)
            .field("meter_role", &self.meter_role)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("pinned_ca_pem", &self.pinned_ca_pem)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Read-only local solar and smart-meter Adapter settings: one Adapter per declared device.
///
/// The Adapter accepts no Request schema and every surface stays standard-class telemetry, so
/// this section is safe under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SolarSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared devices.
    pub devices: Vec<SolarDevice>,
}

/// One EV charger.
///
/// `ev_charger@1` and `switch@1` both accept Requests, so this section is refused under
/// [`SafetyProfile::SideBySideReadonly`]. A credential is optional: OCPP 1.6J has no transport
/// security and an OpenEVSE unit without a web password needs none.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct EvCharger {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this charger owns on the Wrath tree.
    pub owned_prefix: String,
    /// Which local protocol the charger speaks: `"ocpp"` or `"openevse"`.
    pub transport: String,
    /// OpenEVSE host to dial; unused by the OCPP transport, which listens.
    pub host: String,
    /// Address the OCPP listener binds; unused by the OpenEVSE transport.
    pub bind: String,
    /// Device or listener port; `0` means the transport's default port.
    pub port: u16,
    /// Accept only this charge point identity, when set.
    pub charge_point_id: Option<String>,
    /// Identifier sent with a remote start.
    pub id_tag: String,
    /// Lowest current limit the Adapter will send, in amperes.
    pub min_amps: u32,
    /// Highest current limit the Adapter will send, in amperes.
    pub max_amps: u32,
    /// Number of phases used to convert a watt limit into an amp limit.
    pub phases: u8,
    /// Nominal voltage used to convert a watt limit into an amp limit.
    pub nominal_voltage: f64,
    /// Heartbeat interval the Adapter asks a charge point for, in seconds.
    pub heartbeat_interval_secs: u32,
    /// Charging-profile stack level; `0` is the protocol's lowest level and the Adapter default.
    pub stack_level: u32,
    /// Whether an OpenEVSE override is released when the vehicle disconnects.
    pub auto_release: bool,
    /// Optional opaque `secret://` handle holding the OpenEVSE credential.
    pub secret_handle: Option<String>,
    /// Interval between OpenEVSE polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-exchange timeout in seconds.
    pub request_timeout_secs: u64,
    /// Strictly local CIDRs the charger may be reached on, and reached from.
    pub allowed_cidrs: Vec<String>,
}

impl Default for EvCharger {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            transport: "openevse".to_string(),
            host: String::new(),
            bind: "127.0.0.1".to_string(),
            port: 0,
            charge_point_id: None,
            id_tag: "wrath".to_string(),
            min_amps: wrath_adapter_ev::MIN_AMPS,
            max_amps: wrath_adapter_ev::MAX_AMPS_CEILING,
            phases: wrath_adapter_ev::DEFAULT_PHASES,
            nominal_voltage: wrath_adapter_ev::DEFAULT_NOMINAL_VOLTAGE,
            heartbeat_interval_secs: wrath_adapter_ev::DEFAULT_HEARTBEAT_INTERVAL_S,
            stack_level: wrath_adapter_ev::DEFAULT_STACK_LEVEL,
            auto_release: true,
            secret_handle: None,
            poll_interval_secs: wrath_adapter_ev::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_ev::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            allowed_cidrs: wrath_adapter_ev::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for EvCharger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvCharger")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("transport", &self.transport)
            .field("host", &self.host)
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("charge_point_id", &self.charge_point_id)
            .field("id_tag", &self.id_tag)
            .field("min_amps", &self.min_amps)
            .field("max_amps", &self.max_amps)
            .field("phases", &self.phases)
            .field("nominal_voltage", &self.nominal_voltage)
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("stack_level", &self.stack_level)
            .field("auto_release", &self.auto_release)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Local EV charger Adapter settings: one Adapter per declared charger.
///
/// `ev_charger@1` and `switch@1` accept Requests, so this section is refused under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct EvSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared chargers.
    pub chargers: Vec<EvCharger>,
}

/// One OpenSprinkler irrigation controller.
///
/// Opening a valve releases water into a yard, so `valve@1`, `valve.request@1` and
/// `irrigation.control@1` are all critical-class and this section is refused under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct IrrigationController {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this controller owns on the Wrath tree.
    pub owned_prefix: String,
    /// Controller host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Controller HTTP port; `0` means the default HTTP port.
    pub port: u16,
    /// Optional opaque `secret://` handle holding the device password or its MD5 digest.
    pub secret_handle: Option<String>,
    /// Upper bound on one manual zone run, in seconds.
    pub max_run_secs: u32,
    /// Run applied when a request opens a zone without naming a duration, in seconds.
    pub default_run_secs: u32,
    /// Upper bound on a rain delay, in hours.
    pub max_rain_delay_hours: u32,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-exchange timeout in seconds.
    pub request_timeout_secs: u64,
    /// Strictly local CIDRs the controller may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for IrrigationController {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            host: String::new(),
            port: 0,
            secret_handle: None,
            max_run_secs: wrath_adapter_irrigation::DEFAULT_MAX_RUN_SECS,
            default_run_secs: wrath_adapter_irrigation::DEFAULT_RUN_SECS,
            max_rain_delay_hours: wrath_adapter_irrigation::DEFAULT_MAX_RAIN_DELAY_HOURS,
            poll_interval_secs: wrath_adapter_irrigation::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_irrigation::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            allowed_cidrs: wrath_adapter_irrigation::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for IrrigationController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrrigationController")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("max_run_secs", &self.max_run_secs)
            .field("default_run_secs", &self.default_run_secs)
            .field("max_rain_delay_hours", &self.max_rain_delay_hours)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// OpenSprinkler irrigation Adapter settings: one Adapter per declared controller.
///
/// Every actuatable schema is critical-class, so this section is refused under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct IrrigationSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared controllers.
    pub controllers: Vec<IrrigationController>,
}

/// One robot vacuum running Valetudo.
///
/// Valetudo's local API is unauthenticated by design, so this section carries no secret at all.
/// Commands are carried over REST: the daemon wires no MQTT bridge behind the Adapter's MQTT
/// seam, so a publishing command transport cannot be configured here.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct VacuumRobot {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this robot owns on the Wrath tree.
    pub owned_prefix: String,
    /// Robot origin (`http://` or `https://`, no userinfo, no query, no path).
    pub device_base_url: String,
    /// Interval between state polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// TCP connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Strictly local CIDRs the robot may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for VacuumRobot {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            device_base_url: String::new(),
            poll_interval_secs: wrath_adapter_vacuum::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_vacuum::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            connect_timeout_secs: wrath_adapter_vacuum::DEFAULT_CONNECT_TIMEOUT.as_secs(),
            allowed_cidrs: wrath_adapter_vacuum::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

/// Valetudo robot vacuum Adapter settings: one Adapter per declared robot.
///
/// `vacuum@1` accepts Requests, so this section is refused under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct VacuumSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared robots.
    pub robots: Vec<VacuumRobot>,
}

/// Read-only Network UPS Tools Adapter settings.
///
/// The Adapter sends only the two read-only `LIST` commands and accepts no Request at all, so
/// this section is safe under [`SafetyProfile::SideBySideReadonly`]. NUT read access is
/// anonymous, so no credential exists to configure.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct UpsSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Data servers to dial, each `ip:port` or a bare private IPv4 literal.
    pub targets: Vec<String>,
    /// Interval between refreshes in seconds.
    pub poll_interval_secs: u64,
    /// How long a dial may take, in seconds.
    pub connect_timeout_secs: u64,
    /// How long startup waits for the first unit, in seconds.
    pub discovery_wait_secs: u64,
    /// Strictly local CIDRs the data servers may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for UpsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "ups".to_string(),
            owned_prefix: wrath_adapter_ups::DEFAULT_PREFIX.to_string(),
            targets: Vec::new(),
            poll_interval_secs: wrath_adapter_ups::DEFAULT_POLL_INTERVAL.as_secs(),
            connect_timeout_secs: wrath_adapter_ups::DEFAULT_CONNECT_TIMEOUT.as_secs(),
            discovery_wait_secs: wrath_adapter_ups::DEFAULT_DISCOVERY_WAIT.as_secs(),
            allowed_cidrs: wrath_adapter_ups::DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

/// Security and alarm panel Adapter settings.
///
/// The Adapter can arm, disarm, trigger panic, switch siren targets and send notifications, so
/// this section is refused under [`SafetyProfile::SideBySideReadonly`]. A user slot carries
/// either a pre-derived [`wrath_adapter_alarm::PinHash`] as JSON or a flat `secret://` handle
/// whose sealed value is the plaintext PIN, resolved and hashed by the daemon at startup. The
/// configuration file itself never carries a plaintext PIN.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AlarmSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Path of the panel Thing; defaults to `<owned_prefix>/panel`.
    pub panel_path: Option<String>,
    /// Watched contact, motion, occupancy and hazard sensors.
    pub sensors: Vec<AlarmSensorSection>,
    /// User code slots and their arm/disarm/panic permissions.
    pub users: Vec<AlarmUserSection>,
    /// Exit and entry delays in whole seconds.
    pub delays: AlarmDelaySection,
    /// Failed-PIN throttle shared by every code slot.
    pub lockout: AlarmLockoutSection,
    /// `switch@1` targets switched on when triggered and off when disarmed.
    pub siren_targets: Vec<String>,
    /// `notify.send.request@1` targets notified on a trigger.
    pub notify_targets: Vec<String>,
    /// Allows an explicit `force_arm` request to arm past an open contact.
    pub allow_force_arm: bool,
    /// Allows an explicit `bypass_open_sensors` request to arm past an open contact.
    pub allow_bypass_open_sensors: bool,
    /// Requires a valid PIN to arm.
    pub require_pin_to_arm: bool,
    /// Requires a valid PIN to disarm, bypass or silence.
    pub require_pin_to_disarm: bool,
    /// Requires a valid PIN to trigger panic.
    pub require_pin_to_panic: bool,
    /// Tolerated difference between a tick and wall-clock time, in seconds.
    pub max_clock_skew_secs: i64,
}

impl Default for AlarmSection {
    fn default() -> Self {
        let base = wrath_adapter_alarm::AlarmConfig::default();
        Self {
            enabled: false,
            name: base.adapter_name,
            owned_prefix: base.owned_prefix,
            panel_path: None,
            sensors: Vec::new(),
            users: Vec::new(),
            delays: AlarmDelaySection::default(),
            lockout: AlarmLockoutSection::default(),
            siren_targets: Vec::new(),
            notify_targets: Vec::new(),
            allow_force_arm: base.allow_force_arm,
            allow_bypass_open_sensors: base.allow_bypass_open_sensors,
            require_pin_to_arm: base.require_pin_to_arm,
            require_pin_to_disarm: base.require_pin_to_disarm,
            require_pin_to_panic: base.require_pin_to_panic,
            max_clock_skew_secs: base.max_clock_skew_secs,
        }
    }
}

impl AlarmSection {
    /// Builds the adapter configuration this section describes without its user slots.
    ///
    /// The runtime adds users after resolving any `secret://` PIN handles through the Vault.
    pub(crate) fn base_adapter_config(&self) -> wrath_adapter_alarm::AlarmConfig {
        let mut config = wrath_adapter_alarm::AlarmConfig::new(self.owned_prefix.trim());
        config.adapter_name = self.name.trim().to_owned();
        if let Some(path) = self.panel_path.as_deref() {
            config.panel_path = path.trim().to_owned();
        }
        config.sensors = self
            .sensors
            .iter()
            .map(|sensor| {
                let entry = wrath_adapter_alarm::AlarmSensorConfig::new(
                    sensor.path.trim(),
                    sensor.name.trim(),
                    sensor.kind,
                    sensor.zone,
                );
                if sensor.invert {
                    entry.inverted()
                } else {
                    entry
                }
            })
            .collect();
        config.delays =
            wrath_adapter_alarm::DelayConfig::new(self.delays.exit_secs, self.delays.entry_secs);
        config.lockout = wrath_adapter_alarm::LockoutPolicy::new(
            self.lockout.max_failures,
            self.lockout.lockout_secs,
        );
        config.siren_targets = self
            .siren_targets
            .iter()
            .map(|path| path.trim().to_owned())
            .collect();
        config.notify_targets = self
            .notify_targets
            .iter()
            .map(|path| path.trim().to_owned())
            .collect();
        config.allow_force_arm = self.allow_force_arm;
        config.allow_bypass_open_sensors = self.allow_bypass_open_sensors;
        config.require_pin_to_arm = self.require_pin_to_arm;
        config.require_pin_to_disarm = self.require_pin_to_disarm;
        config.require_pin_to_panic = self.require_pin_to_panic;
        config.max_clock_skew_secs = self.max_clock_skew_secs;
        config
    }

    /// Builds the adapter configuration, parsing every inline PIN verifier.
    ///
    /// Users that carry `pin_secret_handle` are resolved later by the runtime, because the
    /// plaintext PIN lives in the Vault and never in this section.
    pub(crate) fn to_adapter_config(
        &self,
    ) -> Result<wrath_adapter_alarm::AlarmConfig, ConfigError> {
        let mut config = self.base_adapter_config();
        config.users = self
            .users
            .iter()
            .filter_map(|user| match user.pin_hash_verifier() {
                Ok(Some(user)) => Some(Ok(user)),
                Ok(None) => None,
                Err(err) => Some(Err(err)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(config)
    }
}

/// One alarm user code slot.
///
/// Either `pin_hash` (a serialized [`wrath_adapter_alarm::PinHash`]) or a flat
/// `pin_secret_handle` (`secret://` name sealed in the Vault) must be set, never both and
/// never a raw PIN. `slot_id` is a string so a numeric TOML key and a quoted one both work.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AlarmUserSection {
    /// Slot number `1..=32` as a decimal string.
    pub slot_id: String,
    /// Human-readable display name.
    pub name: Option<String>,
    /// Serialized [`wrath_adapter_alarm::PinHash`] JSON. Never a plaintext PIN.
    pub pin_hash: Option<String>,
    /// Flat `secret://` Vault handle holding the plaintext PIN.
    pub pin_secret_handle: Option<String>,
    /// Whether this user may arm the panel.
    pub can_arm: bool,
    /// Whether this user may disarm, bypass or silence the panel.
    pub can_disarm: bool,
    /// Whether this user may trigger panic.
    pub can_panic: bool,
}

impl Default for AlarmUserSection {
    fn default() -> Self {
        Self {
            slot_id: "1".to_string(),
            name: None,
            pin_hash: None,
            pin_secret_handle: None,
            can_arm: true,
            can_disarm: true,
            can_panic: true,
        }
    }
}

impl fmt::Debug for AlarmUserSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlarmUserSection")
            .field("slot_id", &self.slot_id)
            .field("name", &self.name)
            .field("pin_hash", &self.pin_hash.as_ref().map(|_| REDACTED))
            .field(
                "pin_secret_handle",
                &self.pin_secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("can_arm", &self.can_arm)
            .field("can_disarm", &self.can_disarm)
            .field("can_panic", &self.can_panic)
            .finish()
    }
}

impl AlarmUserSection {
    /// Parses the slot id into a `1..=32` slot number.
    pub(crate) fn slot_number(&self) -> Result<u8, ConfigError> {
        let raw = self.slot_id.trim();
        let slot = raw.parse::<u8>().map_err(|_| {
            ConfigError::Validation(format!(
                "alarm.users[].slot_id '{raw}' is not a decimal user slot"
            ))
        })?;
        if slot == 0 || usize::from(slot) > wrath_adapter_alarm::config::MAX_USERS {
            return Err(ConfigError::Validation(format!(
                "alarm.users[].slot_id {slot} must be between 1 and {}",
                wrath_adapter_alarm::config::MAX_USERS
            )));
        }
        Ok(slot)
    }

    /// The name installed in the adapter configuration, defaulted from the slot.
    pub(crate) fn display_name(&self, slot: u8) -> String {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map_or_else(|| format!("slot {slot}"), str::to_owned)
    }

    /// Parses this slot's inline verifier, or `None` when it uses a Vault handle.
    pub(crate) fn pin_hash_verifier(
        &self,
    ) -> Result<Option<wrath_adapter_alarm::AlarmUserConfig>, ConfigError> {
        let Some(raw) = secret_handle_of(self.pin_hash.as_deref()) else {
            return Ok(None);
        };
        let slot = self.slot_number()?;
        let pin: wrath_adapter_alarm::PinHash = serde_json::from_str(raw).map_err(|_| {
            ConfigError::Validation(format!(
                "alarm.users[].pin_hash for slot {slot} must be a serialized PinHash, never a plaintext PIN"
            ))
        })?;
        pin.validate().map_err(|err| {
            ConfigError::Validation(format!(
                "alarm.users[].pin_hash for slot {slot} is not a usable verifier: {err}"
            ))
        })?;
        let user = wrath_adapter_alarm::AlarmUserConfig::new(slot, self.display_name(slot), pin)
            .with_permissions(self.can_arm, self.can_disarm, self.can_panic);
        Ok(Some(user))
    }
}

/// One watched alarm sensor.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AlarmSensorSection {
    /// Absolute Thing path the sensor publishes on.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// What the sensor reports.
    pub kind: wrath_adapter_alarm::SensorKind,
    /// Which protected zone the sensor belongs to.
    pub zone: wrath_adapter_alarm::ZoneKind,
    /// Flip a normally-closed contact's raw `open` flag.
    pub invert: bool,
}

impl Default for AlarmSensorSection {
    fn default() -> Self {
        Self {
            path: String::new(),
            name: String::new(),
            kind: wrath_adapter_alarm::SensorKind::Contact,
            zone: wrath_adapter_alarm::ZoneKind::Perimeter,
            invert: false,
        }
    }
}

/// Exit and entry delays, in whole seconds.
#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AlarmDelaySection {
    /// Time between an arm request and the armed mode.
    pub exit_secs: u32,
    /// Time between a perimeter zone opening and the triggered mode.
    pub entry_secs: u32,
}

/// Failed-attempt throttle shared by every code slot.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AlarmLockoutSection {
    /// Consecutive failures allowed before a slot and the global throttle lock out.
    pub max_failures: u8,
    /// Lockout duration, in seconds.
    pub lockout_secs: u32,
}

impl Default for AlarmLockoutSection {
    fn default() -> Self {
        let base = wrath_adapter_alarm::LockoutPolicy::default();
        Self {
            max_failures: base.max_failures,
            lockout_secs: base.lockout_secs,
        }
    }
}

/// Circadian Adaptive Lighting Adapter settings.
///
/// The Adapter requests `brightness@1` and `color_temp@1` on the lights it manages, so this
/// section is refused under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AdaptiveLightingSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Independently switchable zones.
    pub zones: Vec<wrath_adapter_adaptive_lighting::ZoneConfig>,
    /// Smooth night-to-day curve.
    pub curve: wrath_adapter_adaptive_lighting::CircadianCurve,
    /// Sleep-mode target.
    pub sleep: wrath_adapter_adaptive_lighting::SleepConfig,
    /// Manual-override tolerances.
    pub tolerance: wrath_adapter_adaptive_lighting::OverrideTolerance,
    /// Brightness difference ignored when deciding whether to send a Request.
    pub brightness_deadband: f64,
    /// Kelvin difference ignored when deciding whether to send a Request.
    pub kelvin_deadband: u32,
    /// Deadline for each light Request, in milliseconds.
    pub command_deadline_ms: u64,
    /// Route glob observed for `clock.tick@1`.
    pub clock_glob: String,
    /// Route glob observed for `sun@1`.
    pub sun_glob: String,
    /// Route glob observed for light state facts.
    pub light_glob: String,
}

impl Default for AdaptiveLightingSection {
    fn default() -> Self {
        let base = wrath_adapter_adaptive_lighting::AdaptiveLightingConfig::default();
        Self {
            enabled: false,
            name: base.adapter_name,
            owned_prefix: base.owned_prefix,
            zones: base.zones,
            curve: base.curve,
            sleep: base.sleep,
            tolerance: base.tolerance,
            brightness_deadband: base.brightness_deadband,
            kelvin_deadband: base.kelvin_deadband,
            command_deadline_ms: base.command_deadline_ms,
            clock_glob: base.clock_glob,
            sun_glob: base.sun_glob,
            light_glob: base.light_glob,
        }
    }
}

impl AdaptiveLightingSection {
    /// Builds the adapter configuration this section describes.
    pub(crate) fn to_adapter_config(
        &self,
    ) -> wrath_adapter_adaptive_lighting::AdaptiveLightingConfig {
        let mut config =
            wrath_adapter_adaptive_lighting::AdaptiveLightingConfig::new(self.owned_prefix.trim());
        config.adapter_name = self.name.trim().to_owned();
        config.zones = self.zones.clone();
        config.curve = self.curve.clone();
        config.sleep = self.sleep.clone();
        config.tolerance = self.tolerance.clone();
        config.brightness_deadband = self.brightness_deadband;
        config.kelvin_deadband = self.kelvin_deadband;
        config.command_deadline_ms = self.command_deadline_ms;
        config.clock_glob = self.clock_glob.trim().to_owned();
        config.sun_glob = self.sun_glob.trim().to_owned();
        config.light_glob = self.light_glob.trim().to_owned();
        config
    }
}

/// Virtual power and energy estimator Adapter settings.
///
/// The estimator only derives `power@1` and `energy@1` facts from state it observes, so this
/// section is safe under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct PowerCalcSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Longest interval, in seconds, integrated across a sample gap.
    pub max_gap_secs: i64,
    /// Ceiling on the magnitude of one estimated wattage.
    pub max_abs_watts: f64,
    /// Ceiling on a cumulative energy counter.
    pub max_cumulative_kwh: f64,
    /// Integration rule used between samples.
    pub integration: wrath_adapter_powercalc::IntegrationMethod,
    /// Virtual devices to estimate.
    pub devices: Vec<wrath_adapter_powercalc::DeviceConfig>,
}

impl Default for PowerCalcSection {
    fn default() -> Self {
        let base = wrath_adapter_powercalc::PowerCalcConfig::default();
        Self {
            enabled: false,
            name: base.adapter_name,
            // `/adapters` is reserved for daemon-managed Adapter principals, so the daemon
            // section defaults to a house path that the shared prefix policy accepts.
            owned_prefix: "/powercalc".to_owned(),
            max_gap_secs: base.max_gap_secs,
            max_abs_watts: base.max_abs_watts,
            max_cumulative_kwh: base.max_cumulative_kwh,
            integration: base.integration,
            devices: base.devices,
        }
    }
}

impl PowerCalcSection {
    /// Builds the adapter configuration this section describes.
    pub(crate) fn to_adapter_config(&self) -> wrath_adapter_powercalc::PowerCalcConfig {
        let mut config = wrath_adapter_powercalc::PowerCalcConfig::new(self.owned_prefix.trim());
        config.adapter_name = self.name.trim().to_owned();
        config.max_gap_secs = self.max_gap_secs;
        config.max_abs_watts = self.max_abs_watts;
        config.max_cumulative_kwh = self.max_cumulative_kwh;
        config.integration = self.integration;
        config.devices = self.devices.clone();
        config
    }
}

/// Passive home health and diagnostics Adapter settings.
///
/// The Adapter only summarises battery and liveness facts it observes, so this section is safe
/// under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HealthSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Global low-battery threshold in percent.
    pub low_battery_percent: f64,
    /// Global silence threshold in seconds.
    pub stale_after_secs: u64,
    /// Period of the evaluation loop, in milliseconds.
    pub evaluate_interval_ms: u64,
    /// Milestones at which `health.time_in_state@1` is republished.
    pub time_in_state_milestones_secs: Vec<u64>,
    /// Configured batteries, with metadata for the shopping list.
    pub batteries: Vec<HealthBatterySection>,
    /// Explicitly watched Things.
    pub watches: Vec<HealthWatchSection>,
    /// Flows whose targets are audited.
    pub audit_flows: Vec<HealthAuditFlowSection>,
    /// Rooms whose device lists are audited.
    pub audit_rooms: Vec<HealthAuditRoomSection>,
    /// Things whose current state is timed.
    pub state_trackers: Vec<HealthStateTrackerSection>,
    /// Path prefixes excluded from the unroomed-Thing report.
    pub audit_ignore_prefixes: Vec<String>,
}

impl Default for HealthSection {
    fn default() -> Self {
        let base = wrath_adapter_health::HealthConfig::default();
        Self {
            enabled: false,
            name: base.adapter_name,
            // `/adapters` is reserved for daemon-managed Adapter principals, so the daemon
            // section defaults to a house path that the shared prefix policy accepts.
            owned_prefix: "/health".to_owned(),
            low_battery_percent: base.low_battery_percent,
            stale_after_secs: base.stale_after_secs,
            evaluate_interval_ms: base.evaluate_interval_ms,
            time_in_state_milestones_secs: base.time_in_state_milestones_secs,
            batteries: Vec::new(),
            watches: Vec::new(),
            audit_flows: Vec::new(),
            audit_rooms: Vec::new(),
            state_trackers: Vec::new(),
            audit_ignore_prefixes: base.audit_ignore_prefixes,
        }
    }
}

impl HealthSection {
    /// Builds the adapter configuration this section describes.
    pub(crate) fn to_adapter_config(&self) -> wrath_adapter_health::HealthConfig {
        let mut config = wrath_adapter_health::HealthConfig::new(self.owned_prefix.trim());
        config.adapter_name = self.name.trim().to_owned();
        config.low_battery_percent = self.low_battery_percent;
        config.stale_after_secs = self.stale_after_secs;
        config.evaluate_interval_ms = self.evaluate_interval_ms;
        config.time_in_state_milestones_secs = self.time_in_state_milestones_secs.clone();
        config.batteries = self
            .batteries
            .iter()
            .map(|battery| {
                let mut entry = wrath_adapter_health::BatteryConfig::new(
                    battery.path.trim(),
                    battery.name.trim(),
                    battery.battery_type.trim(),
                    battery.quantity,
                );
                if let Some(iso) = battery.last_replaced_iso.as_deref() {
                    entry = entry.with_last_replaced_iso(iso.trim());
                }
                if let Some(percent) = battery.low_threshold_percent {
                    entry = entry.with_low_threshold_percent(percent);
                }
                if let Some(secs) = battery.stale_after_secs {
                    entry = entry.with_stale_after_secs(secs);
                }
                entry
            })
            .collect();
        config.watches = self
            .watches
            .iter()
            .map(|watch| {
                let mut entry =
                    wrath_adapter_health::WatchConfig::new(watch.path.trim(), watch.name.trim());
                if let Some(secs) = watch.stale_after_secs {
                    entry = entry.with_stale_after_secs(secs);
                }
                entry
            })
            .collect();
        config.audit_flows = self
            .audit_flows
            .iter()
            .map(|flow| {
                wrath_adapter_health::AuditFlowConfig::new(flow.id.trim(), flow.name.trim())
                    .with_target_paths(flow.target_paths.iter().map(|path| path.trim()))
            })
            .collect();
        config.audit_rooms = self
            .audit_rooms
            .iter()
            .map(|room| {
                wrath_adapter_health::AuditRoomConfig::new(room.id.trim(), room.name.trim())
                    .with_device_paths(room.device_paths.iter().map(|path| path.trim()))
            })
            .collect();
        config.state_trackers = self
            .state_trackers
            .iter()
            .map(|tracker| {
                wrath_adapter_health::StateTrackerConfig::new(
                    tracker.path.trim(),
                    tracker.name.trim(),
                )
            })
            .collect();
        config.audit_ignore_prefixes = self
            .audit_ignore_prefixes
            .iter()
            .map(|prefix| prefix.trim().to_owned())
            .collect();
        config
    }
}

/// One battery-powered Thing in the health inventory.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HealthBatterySection {
    /// Thing path that publishes `battery@1`.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Battery chemistry or cell label, for example `CR2032`, `AA` or `AAA`.
    pub battery_type: String,
    /// Number of cells the device needs.
    pub quantity: u32,
    /// RFC 3339 timestamp of the last replacement, if known.
    pub last_replaced_iso: Option<String>,
    /// Per-device low-battery threshold in percent.
    pub low_threshold_percent: Option<f64>,
    /// Per-device silence threshold in seconds.
    pub stale_after_secs: Option<u64>,
}

impl Default for HealthBatterySection {
    fn default() -> Self {
        Self {
            path: String::new(),
            name: String::new(),
            battery_type: String::new(),
            quantity: 1,
            last_replaced_iso: None,
            low_threshold_percent: None,
            stale_after_secs: None,
        }
    }
}

/// One explicitly watched Thing in the health inventory.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HealthWatchSection {
    /// Thing path whose activity resets the silence timer.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Silence threshold in seconds; `None` uses the adapter default.
    pub stale_after_secs: Option<u64>,
}

/// One Flow audited by the health Adapter.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HealthAuditFlowSection {
    /// Stable Flow identifier.
    pub id: String,
    /// Human-readable Flow name.
    pub name: String,
    /// Thing paths the Flow is expected to target.
    pub target_paths: Vec<String>,
}

/// One Room audited by the health Adapter.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HealthAuditRoomSection {
    /// Stable Room identifier.
    pub id: String,
    /// Human-readable Room name.
    pub name: String,
    /// Thing paths the Room claims.
    pub device_paths: Vec<String>,
}

/// One Thing whose current state the health Adapter times.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HealthStateTrackerSection {
    /// Thing path to track.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
}

/// Weekly time-block and waste collection Adapter settings.
///
/// A schedule dispatches arbitrary Requests when a slot or reminder fires, so this section is
/// refused under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SchedulerSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Weekly time-block schedules.
    pub schedules: Vec<wrath_adapter_scheduler::ScheduleConfig>,
    /// Waste collection schedules.
    pub waste_schedules: Vec<wrath_adapter_scheduler::WasteScheduleConfig>,
}

impl Default for SchedulerSection {
    fn default() -> Self {
        let base = wrath_adapter_scheduler::SchedulerConfig::default();
        Self {
            enabled: false,
            name: base.adapter_name,
            owned_prefix: base.owned_prefix,
            schedules: base.schedules,
            waste_schedules: base.waste_schedules,
        }
    }
}

impl SchedulerSection {
    /// Builds the adapter configuration this section describes.
    pub(crate) fn to_adapter_config(&self) -> wrath_adapter_scheduler::SchedulerConfig {
        let mut config = wrath_adapter_scheduler::SchedulerConfig::new()
            .with_adapter_name(self.name.trim())
            .with_owned_prefix(self.owned_prefix.trim());
        config.schedules = self.schedules.clone();
        config.waste_schedules = self.waste_schedules.clone();
        config
    }
}

/// Room-level BLE room-presence Adapter settings.
///
/// The Adapter maps advertisements an existing BLE source already publishes to room occupancy,
/// so this section is safe under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct RoomPresenceSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Glob a BLE source publishes `ble.advertisement@1` under; `None` reads no bus feed.
    pub bus_source_glob: Option<String>,
    /// Selected RSSI smoothing strategy.
    pub smoothing: RoomPresenceSmoothingSection,
    /// A scanner reading older than this many seconds stops counting toward a fix.
    pub stale_after_secs: u64,
    /// How long a challenger room must stay ahead before it becomes the assigned room.
    pub dwell_secs: u64,
    /// How much closer a challenger must be, in metres, to start a room change.
    pub distance_margin_m: f64,
    /// Distances are clamped to this many metres.
    pub max_distance_m: f64,
    /// Interval between expiry and dwell evaluations, in whole seconds.
    pub tick_every_secs: u64,
    /// Configured BLE scanners and the room each covers.
    pub scanners: Vec<RoomPresenceScannerSection>,
    /// Devices this Adapter tracks.
    pub devices: Vec<RoomPresenceDeviceSection>,
}

impl Default for RoomPresenceSection {
    fn default() -> Self {
        let base = wrath_adapter_room_presence::RoomPresenceAdapterConfig::default();
        Self {
            enabled: false,
            name: base.adapter_name,
            owned_prefix: base.owned_prefix,
            bus_source_glob: base.bus_source_glob,
            smoothing: RoomPresenceSmoothingSection::Kalman {
                process_noise: 0.25,
                measurement_noise: 6.0,
                initial_variance: 16.0,
            },
            stale_after_secs: base.core.stale_after_secs,
            dwell_secs: base.core.dwell_secs,
            distance_margin_m: base.core.distance_margin_m,
            max_distance_m: base.core.max_distance_m,
            tick_every_secs: base.tick_every_secs,
            scanners: Vec::new(),
            devices: Vec::new(),
        }
    }
}

impl RoomPresenceSection {
    /// Builds the adapter configuration this section describes.
    pub(crate) fn to_adapter_config(
        &self,
    ) -> wrath_adapter_room_presence::RoomPresenceAdapterConfig {
        let core = wrath_adapter_room_presence::RoomPresenceConfig {
            scanners: self
                .scanners
                .iter()
                .map(|scanner| {
                    let mut entry = wrath_adapter_room_presence::ScannerConfig::new(
                        scanner.id.trim(),
                        scanner.room.trim(),
                    )
                    .with_tx_power_dbm(scanner.tx_power_dbm)
                    .with_path_loss_exponent(scanner.path_loss_exponent)
                    .with_calibration_offset_db(scanner.calibration_offset_db);
                    if let (Some(x_m), Some(y_m)) = (scanner.position_x_m, scanner.position_y_m) {
                        entry = entry.with_position_m(x_m, y_m);
                    }
                    entry
                })
                .collect(),
            devices: self
                .devices
                .iter()
                .map(|device| {
                    let mut entry =
                        wrath_adapter_room_presence::TrackedDevice::new(device.id.trim());
                    if let Some(address) = device.address.as_deref() {
                        entry = entry.with_address(address.trim());
                    }
                    if let Some(tag) = device.irk_tag.as_deref() {
                        entry = entry.with_irk_tag(tag.trim());
                    }
                    entry
                })
                .collect(),
            smoothing: self.smoothing.to_core(),
            stale_after_secs: self.stale_after_secs,
            dwell_secs: self.dwell_secs,
            distance_margin_m: self.distance_margin_m,
            max_distance_m: self.max_distance_m,
        };
        let mut config = wrath_adapter_room_presence::RoomPresenceAdapterConfig::new()
            .with_name(self.name.trim())
            .with_owned_prefix(self.owned_prefix.trim())
            .with_core(core)
            .with_tick_every_secs(self.tick_every_secs);
        match self.bus_source_glob.as_deref() {
            Some(glob) => config = config.with_bus_source(glob.trim()),
            None => config = config.without_bus_source(),
        }
        config
    }
}

/// One configured BLE scanner in the room-presence section.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct RoomPresenceScannerSection {
    /// Stable source identifier carried by `ble.advertisement@1`.
    pub id: String,
    /// Room slug this scanner covers, `[a-z0-9_-]{1,32}`.
    pub room: String,
    /// Reference RSSI in dBm at one metre.
    pub tx_power_dbm: f64,
    /// Path-loss exponent for this scanner's environment.
    pub path_loss_exponent: f64,
    /// Offset in dB added to the reference power to correct a scanner-specific bias.
    pub calibration_offset_db: f64,
    /// Optional x position on the deployment's local indoor plane.
    pub position_x_m: Option<f64>,
    /// Optional y position on the deployment's local indoor plane.
    pub position_y_m: Option<f64>,
}

impl Default for RoomPresenceScannerSection {
    fn default() -> Self {
        let base = wrath_adapter_room_presence::ScannerConfig::new("", "");
        Self {
            id: base.id,
            room: base.room,
            tx_power_dbm: base.tx_power_dbm,
            path_loss_exponent: base.path_loss_exponent,
            calibration_offset_db: base.calibration_offset_db,
            position_x_m: None,
            position_y_m: None,
        }
    }
}

/// One tracked device in the room-presence section.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct RoomPresenceDeviceSection {
    /// Slug used in this Adapter's paths and payloads.
    pub id: String,
    /// Public Bluetooth address, in any accepted spelling.
    pub address: Option<String>,
    /// Opaque tag an upstream source attaches to a rotating address.
    pub irk_tag: Option<String>,
}

/// RSSI smoothing selection for the room-presence section.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoomPresenceSmoothingSection {
    /// Exponentially weighted moving average with a weight in `(0, 1]`.
    Ewma {
        /// Weight of the newest measurement.
        alpha: f64,
    },
    /// Scalar Kalman filter over RSSI.
    Kalman {
        /// Process noise added to the variance on every step.
        process_noise: f64,
        /// Measurement noise of one RSSI sample.
        measurement_noise: f64,
        /// Variance assigned before the first measurement.
        initial_variance: f64,
    },
}

impl RoomPresenceSmoothingSection {
    /// Converts this section value to the adapter's smoothing value.
    pub(crate) fn to_core(&self) -> wrath_adapter_room_presence::RssiSmoothing {
        match *self {
            Self::Ewma { alpha } => wrath_adapter_room_presence::RssiSmoothing::Ewma { alpha },
            Self::Kalman {
                process_noise,
                measurement_noise,
                initial_variance,
            } => wrath_adapter_room_presence::RssiSmoothing::Kalman {
                process_noise,
                measurement_noise,
                initial_variance,
            },
        }
    }
}

fn validate_alarm_section(
    section: &AlarmSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "alarm.name", adapter_names)?;
    require_wrath_path(&section.owned_prefix, "alarm.owned_prefix")?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "alarm.owned_prefix")?;
    if section.users.len() > wrath_adapter_alarm::config::MAX_USERS {
        return Err(ConfigError::Validation(format!(
            "alarm.users must declare at most {} slots",
            wrath_adapter_alarm::config::MAX_USERS
        )));
    }

    let mut slots = HashSet::new();
    for (index, user) in section.users.iter().enumerate() {
        let field = format!("alarm.users[{index}]");
        let slot = user.slot_number()?;
        if !slots.insert(slot) {
            return Err(ConfigError::Validation(format!(
                "{field}.slot_id duplicates user slot {slot}"
            )));
        }
        let has_hash = secret_handle_of(user.pin_hash.as_deref()).is_some();
        let has_handle = secret_handle_of(user.pin_secret_handle.as_deref()).is_some();
        if has_hash == has_handle {
            return Err(ConfigError::Validation(format!(
                "{field} must set exactly one of pin_hash or pin_secret_handle"
            )));
        }
        require_flat_secret_handle(
            user.pin_secret_handle.as_deref(),
            &format!("{field}.pin_secret_handle"),
        )?;
        wrath_adapter_alarm::config::validate_name(&user.display_name(slot))
            .map_err(|err| ConfigError::Validation(format!("{field}.name is not usable: {err}")))?;
        // Parses a JSON verifier or rejects a plaintext PIN.
        let _ = user.pin_hash_verifier()?;
    }

    let requires_pin =
        section.require_pin_to_arm || section.require_pin_to_disarm || section.require_pin_to_panic;
    if requires_pin && section.users.is_empty() {
        return Err(ConfigError::Validation(
            "[alarm] a PIN requirement needs at least one configured user slot".to_string(),
        ));
    }

    let mut config = section.to_adapter_config()?;
    if !section.users.is_empty() {
        // Inline verifiers are validated above; the owner requirement is checked directly so a
        // section whose users all resolve through the Vault still validates before start-up.
        config.require_pin_to_arm = false;
        config.require_pin_to_disarm = false;
        config.require_pin_to_panic = false;
    }
    config
        .validate()
        .map_err(|err| ConfigError::Validation(format!("[alarm] {err}")))
}

fn validate_adaptive_lighting_section(
    section: &AdaptiveLightingSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "adaptive_lighting.name", adapter_names)?;
    require_wrath_path(&section.owned_prefix, "adaptive_lighting.owned_prefix")?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "adaptive_lighting.owned_prefix")?;
    section
        .to_adapter_config()
        .validate()
        .map_err(|err| ConfigError::Validation(format!("[adaptive_lighting] {err}")))
}

fn validate_powercalc_section(
    section: &PowerCalcSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "powercalc.name", adapter_names)?;
    require_wrath_path(&section.owned_prefix, "powercalc.owned_prefix")?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "powercalc.owned_prefix")?;
    section
        .to_adapter_config()
        .validate()
        .map_err(|err| ConfigError::Validation(format!("[powercalc] {err}")))
}

fn validate_health_section(
    section: &HealthSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "health.name", adapter_names)?;
    require_wrath_path(&section.owned_prefix, "health.owned_prefix")?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "health.owned_prefix")?;
    section
        .to_adapter_config()
        .validate()
        .map_err(|err| ConfigError::Validation(format!("[health] {err}")))
}

fn validate_scheduler_section(
    section: &SchedulerSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "scheduler.name", adapter_names)?;
    require_wrath_path(&section.owned_prefix, "scheduler.owned_prefix")?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "scheduler.owned_prefix")?;
    section
        .to_adapter_config()
        .validate()
        .map_err(|err| ConfigError::Validation(format!("[scheduler] {err}")))
}

fn validate_room_presence_section(
    section: &RoomPresenceSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "room_presence.name", adapter_names)?;
    require_wrath_path(&section.owned_prefix, "room_presence.owned_prefix")?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "room_presence.owned_prefix")?;
    for (index, scanner) in section.scanners.iter().enumerate() {
        if scanner.position_x_m.is_some() != scanner.position_y_m.is_some() {
            return Err(ConfigError::Validation(format!(
                "room_presence.scanners[{index}] must set both position_x_m and position_y_m, or neither"
            )));
        }
    }
    let config = section.to_adapter_config();
    match config.validate() {
        Ok(()) => Ok(()),
        Err(err) => Err(ConfigError::Validation(format!("[room_presence] {err}"))),
    }
}

/// Google Nest Smart Device Management (SDM) OAuth Adapter settings.
///
/// The Adapter polls Google's cloud API and accepts `thermostat@1` Requests, so it is refused
/// under [`SafetyProfile::SideBySideReadonly`]. The OAuth credential is sealed in the Vault; only
/// its opaque `secret://` handle appears here.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct NestSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Google Cloud project that owns the SDM enterprise.
    pub project_id: String,
    /// Opaque `secret://` handle of the sealed OAuth 2.0 credential.
    pub secret_handle: String,
    /// Full Pub/Sub subscription name (`projects/{project}/subscriptions/{id}`), when events are used.
    pub pubsub_subscription: Option<String>,
    /// SDM REST origin, including the `/v1` prefix.
    pub api_base_url: String,
    /// Pub/Sub REST origin, including the `/v1` prefix.
    pub pubsub_base_url: String,
    /// Hosts the Adapter may resolve; empty derives them from the two origins.
    pub egress_hosts: Vec<String>,
    /// Interval between full device-list polls in seconds.
    pub poll_interval_secs: u64,
    /// Interval between Pub/Sub pulls in seconds.
    pub pubsub_poll_interval_secs: u64,
    /// Per-request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Messages requested per Pub/Sub pull.
    pub max_messages: usize,
}

impl Default for NestSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "nest".to_string(),
            owned_prefix: "/nest".to_string(),
            project_id: String::new(),
            secret_handle: "secret://nest-oauth".to_string(),
            pubsub_subscription: None,
            api_base_url: wrath_adapter_nest::DEFAULT_API_BASE_URL.to_string(),
            pubsub_base_url: wrath_adapter_nest::DEFAULT_PUBSUB_BASE_URL.to_string(),
            egress_hosts: Vec::new(),
            poll_interval_secs: wrath_adapter_nest::DEFAULT_POLL_INTERVAL.as_secs(),
            pubsub_poll_interval_secs: wrath_adapter_nest::DEFAULT_PUBSUB_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_nest::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            max_messages: 10,
        }
    }
}

impl fmt::Debug for NestSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NestSection")
            .field("enabled", &self.enabled)
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("project_id", &self.project_id)
            .field("secret_handle", &REDACTED)
            .field("pubsub_subscription", &self.pubsub_subscription)
            .field("api_base_url", &self.api_base_url)
            .field("pubsub_base_url", &self.pubsub_base_url)
            .field("egress_hosts", &self.egress_hosts)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("pubsub_poll_interval_secs", &self.pubsub_poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("max_messages", &self.max_messages)
            .finish()
    }
}

/// One Sonoff LAN / eWeLink DIY device.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SonoffDevice {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this device owns on the Wrath tree.
    pub owned_prefix: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device HTTP port; `0` means the eWeLink default (8081).
    pub port: u16,
    /// eWeLink device identifier sent in every request.
    pub device_id: String,
    /// Whether payloads are sealed with `MD5(devicekey)`.
    pub sealed: bool,
    /// Whether the device exposes a dimmer surface.
    pub dimmer: bool,
    /// Opaque `secret://` handle holding the eWeLink device key. Required when sealed.
    pub secret_handle: Option<String>,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-exchange timeout in seconds.
    pub request_timeout_secs: u64,
    /// Strictly local CIDRs the device may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for SonoffDevice {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            host: String::new(),
            port: wrath_adapter_sonoff::net_policy::DEFAULT_SONOFF_PORT,
            device_id: String::new(),
            sealed: false,
            dimmer: false,
            secret_handle: None,
            poll_interval_secs: wrath_adapter_sonoff::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_sonoff::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            allowed_cidrs: wrath_adapter_sonoff::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for SonoffDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SonoffDevice")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("device_id", &self.device_id)
            .field("sealed", &self.sealed)
            .field("dimmer", &self.dimmer)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Sonoff LAN / eWeLink DIY Adapter settings: one Adapter per declared device.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SonoffSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared devices.
    pub devices: Vec<SonoffDevice>,
}

/// One Meross LAN device.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct MerossDevice {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this device owns on the Wrath tree.
    pub owned_prefix: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device HTTP port; `0` means the Meross default (80).
    pub port: u16,
    /// Forces a device family: `"plug"`, `"outlet"`, `"bulb"`, `"garage"` or empty to detect.
    pub family: String,
    /// Number of leading channels the device exposes as `cover@1` garage doors. Defaults to the
    /// Adapter's own one-channel default; a plug ignores it.
    pub garage_channels: u32,
    /// Opaque `secret://` handle holding the per-device key. Required when enabled.
    pub secret_handle: Option<String>,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-exchange timeout in seconds.
    pub request_timeout_secs: u64,
    /// Wait between garage end-state observations, in milliseconds.
    pub verification_interval_ms: u64,
    /// Total wait for a garage end state, in milliseconds.
    pub verification_timeout_ms: u64,
    /// Strictly local CIDRs the device may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for MerossDevice {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            host: String::new(),
            port: wrath_adapter_meross::net_policy::DEFAULT_MEROSS_PORT,
            family: String::new(),
            garage_channels: 1,
            secret_handle: None,
            poll_interval_secs: wrath_adapter_meross::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_meross::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            verification_interval_ms: wrath_adapter_meross::DEFAULT_VERIFICATION_INTERVAL_MS,
            verification_timeout_ms: wrath_adapter_meross::DEFAULT_VERIFICATION_TIMEOUT_MS,
            allowed_cidrs: wrath_adapter_meross::DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for MerossDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MerossDevice")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("family", &self.family)
            .field("garage_channels", &self.garage_channels)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("verification_interval_ms", &self.verification_interval_ms)
            .field("verification_timeout_ms", &self.verification_timeout_ms)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Meross LAN Adapter settings: one Adapter per declared device.
///
/// A garage door is `cover@1` and therefore `SafetyClass::Critical`, so this section is refused
/// under [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MerossSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared devices.
    pub devices: Vec<MerossDevice>,
}

/// Govee LAN (UDP multicast) light Adapter settings.
///
/// The Adapter accepts Requests, so it is refused under
/// [`SafetyProfile::SideBySideReadonly`]. The LAN protocol is unauthenticated, so no credential
/// exists to configure.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct GoveeSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// Address the UDP socket binds to.
    pub bind_addr: String,
    /// Destination of the multicast discovery scan.
    pub multicast_addr: String,
    /// UDP port a device accepts commands on.
    pub command_port: u16,
    /// Extra unicast scan destinations probed in addition to the multicast group.
    pub static_targets: Vec<String>,
    /// Interval between discovery scans in seconds.
    pub discovery_interval_secs: u64,
    /// Interval between state refreshes in seconds.
    pub poll_interval_secs: u64,
    /// How long a command waits for its status reply, in milliseconds.
    pub request_timeout_ms: u64,
    /// Extra status queries of a command before it is declared failed.
    pub max_retries: u8,
    /// How long startup waits for the first device, in seconds.
    pub discovery_wait_secs: u64,
    /// Strictly local CIDRs declared as the Adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
}

impl Default for GoveeSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "govee".to_string(),
            owned_prefix: "/govee".to_string(),
            bind_addr: wrath_adapter_govee::DEFAULT_BIND_ADDR.to_string(),
            multicast_addr: wrath_adapter_govee::DEFAULT_MULTICAST_ADDR.to_string(),
            command_port: wrath_adapter_govee::GOVEE_COMMAND_PORT,
            static_targets: Vec::new(),
            discovery_interval_secs: wrath_adapter_govee::DEFAULT_DISCOVERY_INTERVAL.as_secs(),
            poll_interval_secs: wrath_adapter_govee::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_ms: u64::try_from(
                wrath_adapter_govee::DEFAULT_REQUEST_TIMEOUT.as_millis(),
            )
            .unwrap_or(u64::MAX),
            max_retries: wrath_adapter_govee::DEFAULT_MAX_RETRIES,
            discovery_wait_secs: wrath_adapter_govee::DEFAULT_DISCOVERY_WAIT.as_secs(),
            allowed_cidrs: wrath_adapter_govee::DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

/// WiZ LAN (UDP) light and plug Adapter settings.
///
/// WiZ needs no account and no credential: a device answers any host on the same link, so this
/// section declares no secret field at all. The Adapter accepts Requests, so it is refused under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct WizSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this Adapter owns on the Wrath tree.
    pub owned_prefix: String,
    /// `host:port` the UDP socket binds to; port `0` picks a free port.
    pub bind_addr: String,
    /// `host:port` destination of the discovery question.
    pub broadcast_addr: String,
    /// Extra unicast `host:port` destinations asked in addition to the broadcast.
    pub static_targets: Vec<String>,
    /// Lights the person entered, each listed from the start under `<owned_prefix>/<id>`,
    /// before it answers, and asked directly at its address.
    pub lights: Vec<WizLight>,
    /// Interval between discovery questions in seconds.
    pub discovery_interval_secs: u64,
    /// Interval between state refreshes in seconds.
    pub poll_interval_secs: u64,
    /// How long a command waits for its reply before it is retried, in milliseconds.
    pub request_timeout_ms: u64,
    /// How long startup waits for the first device, in seconds.
    pub discovery_wait_secs: u64,
    /// Extra attempts of a command before it is declared failed.
    pub max_retries: u8,
    /// Strictly local CIDRs declared as the Adapter's only permitted egress.
    pub allowed_cidrs: Vec<String>,
}

/// One WiZ light the person entered.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct WizLight {
    /// The id the light is kept by: the last segment of its path.
    pub id: String,
    /// Its `address:port`, a local address literal.
    pub target: String,
}

impl Default for WizSection {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "wiz".to_string(),
            owned_prefix: "/wiz".to_string(),
            bind_addr: wrath_adapter_wiz::DEFAULT_BIND_ADDR.to_string(),
            broadcast_addr: wrath_adapter_wiz::DEFAULT_BROADCAST_ADDR.to_string(),
            static_targets: Vec::new(),
            lights: Vec::new(),
            discovery_interval_secs: wrath_adapter_wiz::DEFAULT_DISCOVERY_INTERVAL.as_secs(),
            poll_interval_secs: wrath_adapter_wiz::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_ms: u64::try_from(
                wrath_adapter_wiz::DEFAULT_REQUEST_TIMEOUT.as_millis(),
            )
            .unwrap_or(u64::MAX),
            discovery_wait_secs: wrath_adapter_wiz::DEFAULT_DISCOVERY_WAIT.as_secs(),
            max_retries: wrath_adapter_wiz::DEFAULT_MAX_RETRIES,
            allowed_cidrs: wrath_adapter_wiz::DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

/// One Bambu Lab LAN-mode printer.
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct BambuPrinter {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this printer owns on the Wrath tree.
    pub owned_prefix: String,
    /// Printer host: a private IPv4 literal or a hostname.
    pub host: String,
    /// Printer MQTT-over-TLS port.
    pub port: u16,
    /// The printer's serial, exactly as it appears in its MQTT topics.
    pub serial: String,
    /// Opaque `secret://` handle holding the LAN access code. Required when enabled.
    pub access_code_handle: Option<String>,
    /// Absolute path to the printer's CA certificate in PEM format.
    ///
    /// When set, the broker certificate is pinned to this CA. Exactly one of this,
    /// `pinned_cert_sha256` and `tls_insecure = true` is required for an enabled printer.
    pub pinned_ca_pem_path: Option<String>,
    /// SHA-256 of the certificate the printer showed the first time the hub reached it (trust
    /// on first use, saved when the printer is added from the app). Only that certificate is
    /// accepted afterwards. To trust a reset or replaced printer, remove it and add it again,
    /// or delete this line and restart.
    pub pinned_cert_sha256: Option<String>,
    /// Whether to accept any TLS certificate the printer presents.
    ///
    /// This is an explicit, fail-closed opt-out: the daemon refuses an enabled printer that
    /// sets neither this nor `pinned_ca_pem_path`.
    pub tls_insecure: bool,
    /// Per-publish timeout in seconds.
    pub publish_timeout_secs: u64,
    /// Strictly local CIDRs the printer may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for BambuPrinter {
    fn default() -> Self {
        Self {
            name: wrath_adapter_bambu::DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: wrath_adapter_bambu::DEFAULT_OWNED_PREFIX.to_string(),
            host: String::new(),
            port: wrath_adapter_bambu::DEFAULT_MQTT_TLS_PORT,
            serial: String::new(),
            access_code_handle: None,
            pinned_ca_pem_path: None,
            pinned_cert_sha256: None,
            tls_insecure: false,
            publish_timeout_secs: wrath_adapter_bambu::DEFAULT_PUBLISH_TIMEOUT.as_secs(),
            allowed_cidrs: wrath_adapter_bambu::DEFAULT_LOCAL_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for BambuPrinter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BambuPrinter")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("serial", &self.serial)
            .field(
                "access_code_handle",
                &self.access_code_handle.as_ref().map(|_| REDACTED),
            )
            .field("pinned_ca_pem_path", &self.pinned_ca_pem_path)
            .field("pinned_cert_sha256", &self.pinned_cert_sha256)
            .field("tls_insecure", &self.tls_insecure)
            .field("publish_timeout_secs", &self.publish_timeout_secs)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Bambu Lab LAN-mode 3D printer Adapter settings: one Adapter per declared printer.
///
/// `printer3d@1` is `SafetyClass::Critical`, so this section is refused under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct BambuSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared printers.
    pub printers: Vec<BambuPrinter>,
}

/// One local HVAC controller (Midea LAN or Venstar ColorTouch).
#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HvacController {
    /// Adapter name; also the last segment of its principal (`/adapters/<name>`).
    pub name: String,
    /// Path prefix this controller owns on the Wrath tree.
    pub owned_prefix: String,
    /// Protocol family: `"midea"` or `"venstar"`.
    pub kind: String,
    /// Device host: a private IPv4 literal or a hostname the shell resolves and re-checks.
    pub host: String,
    /// Device port; `0` means the protocol's default port.
    pub port: u16,
    /// Midea protocol revision: `"2"` or `"3"`.
    pub midea_version: String,
    /// Preferred Venstar unit: `"fahrenheit"` or `"celsius"`.
    pub venstar_unit: String,
    /// Opaque `secret://` handle holding a Midea v2 token/key pair. Required for v2.
    pub secret_handle: Option<String>,
    /// Interval between polls in seconds.
    pub poll_interval_secs: u64,
    /// Per-exchange timeout in seconds.
    pub request_timeout_secs: u64,
    /// Strictly local CIDRs the controller may be reached on.
    pub allowed_cidrs: Vec<String>,
}

impl Default for HvacController {
    fn default() -> Self {
        Self {
            name: String::new(),
            owned_prefix: String::new(),
            kind: "midea".to_string(),
            host: String::new(),
            port: 0,
            midea_version: "3".to_string(),
            venstar_unit: "fahrenheit".to_string(),
            secret_handle: None,
            poll_interval_secs: wrath_adapter_hvac::DEFAULT_POLL_INTERVAL.as_secs(),
            request_timeout_secs: wrath_adapter_hvac::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            allowed_cidrs: wrath_adapter_hvac::DEFAULT_HVAC_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_string())
                .collect(),
        }
    }
}

impl fmt::Debug for HvacController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HvacController")
            .field("name", &self.name)
            .field("owned_prefix", &self.owned_prefix)
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("midea_version", &self.midea_version)
            .field("venstar_unit", &self.venstar_unit)
            .field(
                "secret_handle",
                &self.secret_handle.as_ref().map(|_| REDACTED),
            )
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .finish()
    }
}

/// Local HVAC and thermal-comfort Adapter settings: one Adapter per declared controller.
///
/// `thermostat@1` accepts Requests, so this section is refused under
/// [`SafetyProfile::SideBySideReadonly`].
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HvacSection {
    /// Whether the Adapters are started.
    pub enabled: bool,
    /// Declared controllers.
    pub controllers: Vec<HvacController>,
}

fn validate_nest_section(
    section: &NestSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    require_flat_secret_handle(Some(&section.secret_handle), "nest.secret_handle")?;
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "nest.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "nest.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "nest.owned_prefix")?;
    require_non_empty(&section.project_id, "nest.project_id")?;
    if secret_handle_of(Some(&section.secret_handle)).is_none() {
        return Err(ConfigError::Validation(
            "nest.secret_handle must be set when the Nest Adapter is enabled".to_string(),
        ));
    }
    require_endpoint_url(&section.api_base_url, "nest.api_base_url")?;
    require_endpoint_url(&section.pubsub_base_url, "nest.pubsub_base_url")?;
    if let Some(subscription) = section.pubsub_subscription.as_deref() {
        require_non_empty(subscription, "nest.pubsub_subscription")?;
    }
    for (index, host) in section.egress_hosts.iter().enumerate() {
        require_non_empty(host, &format!("nest.egress_hosts[{index}]"))?;
    }
    if section.poll_interval_secs == 0
        || section.pubsub_poll_interval_secs == 0
        || section.request_timeout_secs == 0
    {
        return Err(ConfigError::Validation(
            "nest poll_interval_secs, pubsub_poll_interval_secs and request_timeout_secs must all be greater than zero"
                .to_string(),
        ));
    }
    if !(1..=wrath_adapter_nest::MAX_MESSAGES).contains(&section.max_messages) {
        return Err(ConfigError::Validation(format!(
            "nest.max_messages must be in 1..={}",
            wrath_adapter_nest::MAX_MESSAGES
        )));
    }
    Ok(())
}

fn validate_sonoff_section(
    section: &SonoffSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, device) in section.devices.iter().enumerate() {
        let field = format!("sonoff.devices[{index}]");
        require_flat_secret_handle(
            device.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&device.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &device.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&device.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(device.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another Sonoff device prefix"
            )));
        }
        wrath_adapter_sonoff::net_policy::validate_host(device.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local device host: {err}"))
        })?;
        if device.port != 0 {
            wrath_adapter_sonoff::net_policy::validate_port(device.port).map_err(|err| {
                ConfigError::Validation(format!("{field}.port is not usable: {err}"))
            })?;
        }
        if device.device_id.len() > wrath_adapter_sonoff::codec::MAX_TEXT_BYTES
            || !device
                .device_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(ConfigError::Validation(format!(
                "{field}.device_id must be empty or a short device identifier"
            )));
        }
        if device.sealed && secret_handle_of(device.secret_handle.as_deref()).is_none() {
            return Err(ConfigError::Validation(format!(
                "{field}.secret_handle is required for a sealed device"
            )));
        }
        if device.poll_interval_secs == 0 || device.request_timeout_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs and request_timeout_secs must both be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &device.allowed_cidrs)?;
    }
    if section.enabled && section.devices.is_empty() {
        return Err(ConfigError::Validation(
            "sonoff.devices must not be empty when the Sonoff Adapter is enabled".to_string(),
        ));
    }
    if section.devices.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "sonoff.devices must declare at most {MAX_DECLARED_DEVICES} devices"
        )));
    }
    Ok(())
}

fn validate_meross_section(
    section: &MerossSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, device) in section.devices.iter().enumerate() {
        let field = format!("meross.devices[{index}]");
        require_flat_secret_handle(
            device.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&device.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &device.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&device.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(device.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another Meross device prefix"
            )));
        }
        wrath_adapter_meross::net_policy::validate_host(device.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local device host: {err}"))
        })?;
        if device.port != 0 {
            wrath_adapter_meross::net_policy::validate_port(device.port).map_err(|err| {
                ConfigError::Validation(format!("{field}.port is not usable: {err}"))
            })?;
        }
        if !matches!(
            device.family.trim().to_ascii_lowercase().as_str(),
            "" | "plug" | "outlet" | "bulb" | "garage"
        ) {
            return Err(ConfigError::Validation(format!(
                "{field}.family must be plug, outlet, bulb, garage or empty"
            )));
        }
        if !(1..=wrath_adapter_meross::MAX_CHANNEL_INDEX + 1).contains(&device.garage_channels) {
            return Err(ConfigError::Validation(format!(
                "{field}.garage_channels must be in 1..={}",
                wrath_adapter_meross::MAX_CHANNEL_INDEX + 1
            )));
        }
        if secret_handle_of(device.secret_handle.as_deref()).is_none() {
            return Err(ConfigError::Validation(format!(
                "{field}.secret_handle must be set when the Meross Adapter is enabled"
            )));
        }
        if device.poll_interval_secs == 0
            || device.request_timeout_secs == 0
            || device.verification_interval_ms == 0
            || device.verification_timeout_ms == 0
        {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs, request_timeout_secs and both verification timeouts must be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &device.allowed_cidrs)?;
    }
    if section.enabled && section.devices.is_empty() {
        return Err(ConfigError::Validation(
            "meross.devices must not be empty when the Meross Adapter is enabled".to_string(),
        ));
    }
    if section.devices.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "meross.devices must declare at most {MAX_DECLARED_DEVICES} devices"
        )));
    }
    Ok(())
}

fn validate_govee_section(
    section: &GoveeSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "govee.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "govee.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "govee.owned_prefix")?;
    section
        .bind_addr
        .trim()
        .parse::<SocketAddr>()
        .map_err(|err| {
            ConfigError::Validation(format!("govee.bind_addr is not a socket address: {err}"))
        })?;
    section
        .multicast_addr
        .trim()
        .parse::<SocketAddr>()
        .map_err(|err| {
            ConfigError::Validation(format!(
                "govee.multicast_addr is not a socket address: {err}"
            ))
        })?;
    if section.command_port == 0 {
        return Err(ConfigError::Validation(
            "govee.command_port must be greater than zero".to_string(),
        ));
    }
    if section.max_retries > wrath_adapter_govee::MAX_RETRY_LIMIT {
        return Err(ConfigError::Validation(format!(
            "govee.max_retries must be at most {}",
            wrath_adapter_govee::MAX_RETRY_LIMIT
        )));
    }
    for (index, target) in section.static_targets.iter().enumerate() {
        target.trim().parse::<SocketAddr>().map_err(|err| {
            ConfigError::Validation(format!(
                "govee.static_targets[{index}] is not a socket address: {err}"
            ))
        })?;
    }
    if section.discovery_interval_secs == 0
        || section.poll_interval_secs == 0
        || section.request_timeout_ms == 0
    {
        return Err(ConfigError::Validation(
            "govee discovery_interval_secs, poll_interval_secs and request_timeout_ms must all be greater than zero"
                .to_string(),
        ));
    }
    require_strictly_local_cidrs("govee.allowed_cidrs", &section.allowed_cidrs)?;
    Ok(())
}

fn validate_wiz_section(
    section: &WizSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "wiz.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "wiz.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "wiz.owned_prefix")?;
    for (field, value) in [
        ("wiz.bind_addr", section.bind_addr.as_str()),
        ("wiz.broadcast_addr", section.broadcast_addr.as_str()),
    ] {
        value.trim().parse::<SocketAddr>().map_err(|err| {
            ConfigError::Validation(format!("{field} must be a host:port socket address: {err}"))
        })?;
    }
    for target in &section.static_targets {
        require_local_socket_addr(target, "wiz.static_targets[]")?;
    }
    for light in &section.lights {
        if light.id.trim().is_empty() {
            return Err(ConfigError::Validation(
                "wiz.lights[].id must not be empty".to_string(),
            ));
        }
        require_local_socket_addr(&light.target, "wiz.lights[].target")?;
    }
    if section.discovery_interval_secs == 0
        || section.poll_interval_secs == 0
        || section.request_timeout_ms == 0
        || section.discovery_wait_secs == 0
    {
        return Err(ConfigError::Validation(
            "wiz discovery_interval_secs, poll_interval_secs, request_timeout_ms and discovery_wait_secs must all be greater than zero".to_string(),
        ));
    }
    if section.max_retries > wrath_adapter_wiz::MAX_RETRY_LIMIT {
        return Err(ConfigError::Validation(format!(
            "wiz.max_retries must not exceed {}",
            wrath_adapter_wiz::MAX_RETRY_LIMIT
        )));
    }
    require_strictly_local_cidrs("wiz.allowed_cidrs", &section.allowed_cidrs)?;
    Ok(())
}

fn validate_bambu_section(
    section: &BambuSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, printer) in section.printers.iter().enumerate() {
        let field = format!("bambu.printers[{index}]");
        require_flat_secret_handle(
            printer.access_code_handle.as_deref(),
            &format!("{field}.access_code_handle"),
        )?;
        let pinned_ca = printer
            .pinned_ca_pem_path
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty());
        if let Some(path) = pinned_ca {
            require_absolute_host_path(Path::new(path), &format!("{field}.pinned_ca_pem_path"))?;
        }
        if !section.enabled {
            continue;
        }
        require_adapter_name(&printer.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &printer.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&printer.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(printer.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another Bambu printer prefix"
            )));
        }
        // The printer crate takes a host-owned transport and does not ship a host validator of
        // its own; the HVAC policy is the same private-literal-or-name rule every LAN Adapter
        // here uses.
        wrath_adapter_hvac::net_policy::validate_host(printer.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local device host: {err}"))
        })?;
        if printer.port == 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.port must be greater than zero"
            )));
        }
        if !wrath_adapter_bambu::is_safe_serial(printer.serial.trim()) {
            return Err(ConfigError::Validation(format!(
                "{field}.serial is not a usable printer serial"
            )));
        }
        if secret_handle_of(printer.access_code_handle.as_deref()).is_none() {
            return Err(ConfigError::Validation(format!(
                "{field}.access_code_handle must be set when the Bambu Adapter is enabled"
            )));
        }
        let pinned_cert = printer
            .pinned_cert_sha256
            .as_deref()
            .map(str::trim)
            .filter(|pin| !pin.is_empty());
        if let Some(pin) = pinned_cert {
            if !wrath_adapter_sdk::tls_pin::is_certificate_fingerprint(pin) {
                return Err(ConfigError::Validation(format!(
                    "{field}.pinned_cert_sha256 must be 64 lower-case hexadecimal characters; remove the printer and add it again to save a new one"
                )));
            }
        }
        let chosen = [pinned_ca.is_some(), pinned_cert.is_some(), printer.tls_insecure]
            .iter()
            .filter(|set| **set)
            .count();
        match chosen {
            1 => {}
            0 => {
                return Err(ConfigError::Validation(format!(
                    "{field} must set pinned_ca_pem_path or pinned_cert_sha256, or explicitly opt out with tls_insecure = true"
                )));
            }
            _ => {
                return Err(ConfigError::Validation(format!(
                    "{field} sets more than one of pinned_ca_pem_path, pinned_cert_sha256 and tls_insecure = true; choose one"
                )));
            }
        }
        if printer.publish_timeout_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.publish_timeout_secs must be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &printer.allowed_cidrs)?;
    }
    if section.enabled && section.printers.is_empty() {
        return Err(ConfigError::Validation(
            "bambu.printers must not be empty when the Bambu Adapter is enabled".to_string(),
        ));
    }
    if section.printers.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "bambu.printers must declare at most {MAX_DECLARED_DEVICES} printers"
        )));
    }
    Ok(())
}

fn validate_hvac_section(
    section: &HvacSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, controller) in section.controllers.iter().enumerate() {
        let field = format!("hvac.controllers[{index}]");
        require_flat_secret_handle(
            controller.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&controller.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &controller.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&controller.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(controller.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another HVAC controller prefix"
            )));
        }
        let kind = controller.kind.trim().to_ascii_lowercase();
        if !matches!(kind.as_str(), "midea" | "venstar") {
            return Err(ConfigError::Validation(format!(
                "{field}.kind must be midea or venstar"
            )));
        }
        wrath_adapter_hvac::net_policy::validate_host(controller.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local device host: {err}"))
        })?;
        if controller.port != 0 {
            wrath_adapter_hvac::net_policy::validate_port(controller.port).map_err(|err| {
                ConfigError::Validation(format!("{field}.port is not usable: {err}"))
            })?;
        }
        if !matches!(controller.midea_version.trim(), "" | "2" | "3") {
            return Err(ConfigError::Validation(format!(
                "{field}.midea_version must be 2 or 3"
            )));
        }
        if !matches!(
            controller.venstar_unit.trim().to_ascii_lowercase().as_str(),
            "" | "fahrenheit" | "celsius"
        ) {
            return Err(ConfigError::Validation(format!(
                "{field}.venstar_unit must be fahrenheit or celsius"
            )));
        }
        // A Midea v2 unit encrypts its payload with a per-device token/key pair, so the
        // Adapter cannot be built without one.
        if kind == "midea"
            && controller.midea_version.trim() == "2"
            && secret_handle_of(controller.secret_handle.as_deref()).is_none()
        {
            return Err(ConfigError::Validation(format!(
                "{field}.secret_handle is required for a Midea v2 controller"
            )));
        }
        if controller.poll_interval_secs == 0 || controller.request_timeout_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs and request_timeout_secs must both be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &controller.allowed_cidrs)?;
    }
    if section.enabled && section.controllers.is_empty() {
        return Err(ConfigError::Validation(
            "hvac.controllers must not be empty when the HVAC Adapter is enabled".to_string(),
        ));
    }
    if section.controllers.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "hvac.controllers must declare at most {MAX_DECLARED_DEVICES} controllers"
        )));
    }
    Ok(())
}

fn validate_tuya_section(
    section: &TuyaSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, device) in section.devices.iter().enumerate() {
        let field = format!("tuya.devices[{index}]");
        require_flat_secret_handle(
            device.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&device.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &device.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&device.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(device.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another Tuya device prefix"
            )));
        }
        wrath_adapter_tuya::net_policy::validate_host(device.host.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local device host: {err}"))
        })?;
        // Port `0` means the protocol's default port, which the shell applies.
        if device.port != 0 {
            wrath_adapter_tuya::net_policy::validate_port(device.port).map_err(|err| {
                ConfigError::Validation(format!("{field}.port is not usable: {err}"))
            })?;
        }
        if wrath_adapter_tuya::TuyaVersion::parse(device.version.trim()).is_none() {
            return Err(ConfigError::Validation(format!(
                "{field}.version must be one of 3.3, 3.4, 3.5"
            )));
        }
        for (label, value) in [
            ("device_id", device.device_id.as_deref()),
            ("uid", device.uid.as_deref()),
        ] {
            if let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) {
                // The codec's own rule: a short run of ASCII alphanumerics, `-` and `_`.
                let safe = value.len() <= wrath_adapter_tuya::MAX_IDENTIFIER_BYTES
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
                if !safe {
                    return Err(ConfigError::Validation(format!(
                        "{field}.{label} must be at most {} bytes of [A-Za-z0-9_-]",
                        wrath_adapter_tuya::MAX_IDENTIFIER_BYTES
                    )));
                }
            }
        }
        // The Adapter cannot be built without a local key, so a missing handle is refused here
        // rather than aborting the boot.
        if secret_handle_of(device.secret_handle.as_deref()).is_none() {
            return Err(ConfigError::Validation(format!(
                "{field}.secret_handle must be set when the Tuya Adapter is enabled"
            )));
        }
        wrath_adapter_tuya::DpMap::from_json(device.dp_map.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.dp_map is not a usable mapping: {err}"))
        })?;
        if device.poll_interval_secs == 0
            || device.heartbeat_interval_secs == 0
            || device.request_timeout_secs == 0
        {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs, heartbeat_interval_secs and request_timeout_secs must all be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &device.allowed_cidrs)?;
    }
    if section.enabled && section.devices.is_empty() {
        return Err(ConfigError::Validation(
            "tuya.devices must not be empty when the Tuya Adapter is enabled".to_string(),
        ));
    }
    if section.devices.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "tuya.devices must declare at most {MAX_DECLARED_DEVICES} devices"
        )));
    }
    Ok(())
}

fn validate_frigate_section(
    section: &FrigateSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, source) in section.sources.iter().enumerate() {
        let field = format!("frigate.sources[{index}]");
        require_flat_secret_handle(
            source.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&source.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &source.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&source.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(source.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another Frigate source prefix"
            )));
        }
        require_one_of(
            &source.backend,
            &["frigate", "reolink"],
            &format!("{field}.backend"),
        )?;
        if !wrath_adapter_frigate::is_local_host(source.host.trim()) {
            return Err(ConfigError::Validation(format!(
                "{field}.host must be a local address literal or a .local name"
            )));
        }
        // Port `0` means the backend's default port, which the shell applies.
        if source.port != 0 {
            wrath_adapter_frigate::validate_port(source.port).map_err(|err| {
                ConfigError::Validation(format!("{field}.port is not usable: {err}"))
            })?;
        }
        if !wrath_adapter_frigate::is_valid_topic_prefix(source.topic_prefix.trim()) {
            return Err(ConfigError::Validation(format!(
                "{field}.topic_prefix must be 1 to 32 characters of [A-Za-z0-9_-]"
            )));
        }
        if source.camera_allowlist.len() > wrath_adapter_frigate::MAX_CAMERA_ALLOWLIST {
            return Err(ConfigError::Validation(format!(
                "{field}.camera_allowlist must name at most {} cameras",
                wrath_adapter_frigate::MAX_CAMERA_ALLOWLIST
            )));
        }
        for camera in &source.camera_allowlist {
            require_non_empty(camera, &format!("{field}.camera_allowlist[]"))?;
        }
        if source.event_lookback_secs == 0
            || source.poll_interval_secs == 0
            || source.startup_wait_secs == 0
            || source.connect_timeout_secs == 0
            || source.request_timeout_secs == 0
        {
            return Err(ConfigError::Validation(format!(
                "{field} event_lookback_secs, poll_interval_secs, startup_wait_secs, connect_timeout_secs and request_timeout_secs must all be greater than zero"
            )));
        }
        if source.max_events_per_poll == 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.max_events_per_poll must be greater than zero"
            )));
        }
        if source.max_response_bytes == 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.max_response_bytes must be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &source.allowed_cidrs)?;
    }
    if section.enabled && section.sources.is_empty() {
        return Err(ConfigError::Validation(
            "frigate.sources must not be empty when the Frigate Adapter is enabled".to_string(),
        ));
    }
    if section.sources.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "frigate.sources must declare at most {MAX_DECLARED_DEVICES} sources"
        )));
    }
    Ok(())
}

fn validate_solar_section(
    section: &SolarSection,
    mqtt: Option<&MqttSection>,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, device) in section.devices.iter().enumerate() {
        let field = format!("solar.devices[{index}]");
        require_flat_secret_handle(
            device.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&device.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &device.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&device.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(device.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another solar device prefix"
            )));
        }
        require_one_of(
            &device.dialect,
            &["envoy", "sunspec", "dsmr"],
            &format!("{field}.dialect"),
        )?;
        require_one_of(&device.transport, &["tcp", "mqtt"], &format!("{field}.transport"))?;
        let host = if device.transport.trim() == "mqtt" {
            if device.dialect.trim() != "dsmr" || !device.host.is_empty() || device.port != 0
                || device.secret_handle.is_some() || device.pinned_ca_pem.is_some()
            {
                return Err(ConfigError::Validation(format!(
                    "{field}.transport = mqtt requires dsmr and uses the host, port and credentials from [mqtt]"
                )));
            }
            let topic = device.topic.as_deref().unwrap_or_default();
            if topic.len() > u16::MAX as usize || topic.starts_with("$share/") || topic.starts_with("$queue/")
                || topic.chars().any(char::is_control)
                || wrath_adapter_mqtt::discovery::validate_concrete_mqtt_topic("topic", topic).is_err()
            {
                return Err(ConfigError::Validation(format!("{field}.topic must be one exact MQTT topic")));
            }
            let broker = mqtt.filter(|broker| broker.enabled).ok_or_else(|| {
                ConfigError::Validation(format!("{field}.transport = mqtt requires an enabled [mqtt] broker"))
            })?;
            broker.host.as_str()
        } else {
            if device.topic.is_some() {
                return Err(ConfigError::Validation(format!("{field}.topic requires transport = mqtt")));
            }
            device.host.trim()
        };
        wrath_adapter_solar::net_policy::validate_host(host).map_err(|err| {
            ConfigError::Validation(format!("{field}.host must be a local device host: {err}"))
        })?;
        // Port `0` means the dialect's default port, which the shell applies.
        if device.port != 0 {
            wrath_adapter_solar::net_policy::validate_port(device.port).map_err(|err| {
                ConfigError::Validation(format!("{field}.port is not usable: {err}"))
            })?;
        }
        wrath_adapter_solar::net_policy::validate_scheme(device.scheme.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.scheme must be http or https: {err}"))
        })?;
        require_one_of(
            &device.meter_role,
            &["grid", "production", "consumption"],
            &format!("{field}.meter_role"),
        )?;
        if device.unit_id == 0 || device.unit_id > 247 {
            return Err(ConfigError::Validation(format!(
                "{field}.unit_id must be in 1..=247"
            )));
        }
        if let Some(pem) = device
            .pinned_ca_pem
            .as_deref()
            .filter(|pem| !pem.trim().is_empty())
        {
            require_non_empty(pem, &format!("{field}.pinned_ca_pem"))?;
        }
        if device.poll_interval_secs == 0 || device.request_timeout_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs and request_timeout_secs must both be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &device.allowed_cidrs)?;
    }
    if section.enabled && section.devices.is_empty() {
        return Err(ConfigError::Validation(
            "solar.devices must not be empty when the solar Adapter is enabled".to_string(),
        ));
    }
    if section.devices.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "solar.devices must declare at most {MAX_DECLARED_DEVICES} devices"
        )));
    }
    Ok(())
}

fn validate_ev_section(
    section: &EvSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, charger) in section.chargers.iter().enumerate() {
        let field = format!("ev.chargers[{index}]");
        require_flat_secret_handle(
            charger.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&charger.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &charger.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&charger.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(charger.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another EV charger prefix"
            )));
        }
        require_one_of(
            &charger.transport,
            &["ocpp", "openevse"],
            &format!("{field}.transport"),
        )?;
        // The OCPP transport listens, so only the OpenEVSE transport dials a host; the bind
        // address is validated the other way round.
        if charger.transport.trim() == "ocpp" {
            wrath_adapter_ev::net_policy::validate_bind(charger.bind.trim()).map_err(|err| {
                ConfigError::Validation(format!("{field}.bind must be a local literal: {err}"))
            })?;
        } else {
            wrath_adapter_ev::net_policy::validate_host(charger.host.trim()).map_err(|err| {
                ConfigError::Validation(format!("{field}.host must be a local device host: {err}"))
            })?;
        }
        // Port `0` means the transport's default port, which the shell applies.
        if charger.port != 0 {
            wrath_adapter_ev::net_policy::validate_port(charger.port).map_err(|err| {
                ConfigError::Validation(format!("{field}.port is not usable: {err}"))
            })?;
        }
        if let Some(identity) = charger
            .charge_point_id
            .as_deref()
            .map(str::trim)
            .filter(|identity| !identity.is_empty())
        {
            wrath_adapter_ev::net_policy::validate_identity(identity).map_err(|err| {
                ConfigError::Validation(format!(
                    "{field}.charge_point_id is not a safe identifier: {err}"
                ))
            })?;
        }
        if !wrath_adapter_ev::is_valid_id_tag(charger.id_tag.trim()) {
            return Err(ConfigError::Validation(format!(
                "{field}.id_tag must be 1..=20 characters of letters, digits, '-', '_' or '.'"
            )));
        }
        if charger.min_amps == 0
            || charger.max_amps == 0
            || charger.min_amps > charger.max_amps
            || charger.max_amps > wrath_adapter_ev::MAX_AMPS_CEILING
        {
            return Err(ConfigError::Validation(format!(
                "{field} min_amps and max_amps must satisfy 1 <= min_amps <= max_amps <= {}",
                wrath_adapter_ev::MAX_AMPS_CEILING
            )));
        }
        if charger.phases == 0 || charger.phases > 3 {
            return Err(ConfigError::Validation(format!(
                "{field}.phases must be 1, 2 or 3"
            )));
        }
        if !charger.nominal_voltage.is_finite()
            || charger.nominal_voltage <= 0.0
            || charger.nominal_voltage > wrath_adapter_ev::MAX_VOLTS
        {
            return Err(ConfigError::Validation(format!(
                "{field}.nominal_voltage must be a finite value in (0, {}]",
                wrath_adapter_ev::MAX_VOLTS
            )));
        }
        if charger.heartbeat_interval_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field}.heartbeat_interval_secs must be greater than zero"
            )));
        }
        if charger.poll_interval_secs == 0 || charger.request_timeout_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs and request_timeout_secs must both be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &charger.allowed_cidrs)?;
    }
    if section.enabled && section.chargers.is_empty() {
        return Err(ConfigError::Validation(
            "ev.chargers must not be empty when the EV Adapter is enabled".to_string(),
        ));
    }
    if section.chargers.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "ev.chargers must declare at most {MAX_DECLARED_DEVICES} chargers"
        )));
    }
    Ok(())
}

fn validate_irrigation_section(
    section: &IrrigationSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, controller) in section.controllers.iter().enumerate() {
        let field = format!("irrigation.controllers[{index}]");
        require_flat_secret_handle(
            controller.secret_handle.as_deref(),
            &format!("{field}.secret_handle"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&controller.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(
            &controller.owned_prefix,
            &format!("{field}.owned_prefix"),
        )?;
        require_wrath_path(&controller.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(controller.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another irrigation controller prefix"
            )));
        }
        wrath_adapter_irrigation::net_policy::validate_host(controller.host.trim()).map_err(
            |err| {
                ConfigError::Validation(format!("{field}.host must be a local device host: {err}"))
            },
        )?;
        // Port `0` means the default HTTP port, which the shell applies.
        if controller.port != 0 {
            wrath_adapter_irrigation::net_policy::validate_port(controller.port).map_err(
                |err| ConfigError::Validation(format!("{field}.port is not usable: {err}")),
            )?;
        }
        // The pure core clamps both bounds, but a configuration that asks for more than the hard
        // ceiling is refused here rather than silently shortened.
        if controller.max_run_secs == 0
            || controller.max_run_secs > wrath_adapter_irrigation::HARD_MAX_RUN_SECS
        {
            return Err(ConfigError::Validation(format!(
                "{field}.max_run_secs must be in 1..={}",
                wrath_adapter_irrigation::HARD_MAX_RUN_SECS
            )));
        }
        if controller.default_run_secs == 0 || controller.default_run_secs > controller.max_run_secs
        {
            return Err(ConfigError::Validation(format!(
                "{field}.default_run_secs must be in 1..={field}.max_run_secs"
            )));
        }
        if controller.max_rain_delay_hours > wrath_adapter_irrigation::HARD_MAX_RAIN_DELAY_HOURS {
            return Err(ConfigError::Validation(format!(
                "{field}.max_rain_delay_hours must be at most {}",
                wrath_adapter_irrigation::HARD_MAX_RAIN_DELAY_HOURS
            )));
        }
        if controller.poll_interval_secs == 0 || controller.request_timeout_secs == 0 {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs and request_timeout_secs must both be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &controller.allowed_cidrs)?;
    }
    if section.enabled && section.controllers.is_empty() {
        return Err(ConfigError::Validation(
            "irrigation.controllers must not be empty when the irrigation Adapter is enabled"
                .to_string(),
        ));
    }
    if section.controllers.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "irrigation.controllers must declare at most {MAX_DECLARED_DEVICES} controllers"
        )));
    }
    Ok(())
}

fn validate_vacuum_section(
    section: &VacuumSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    let mut prefixes: HashSet<String> = HashSet::new();
    for (index, robot) in section.robots.iter().enumerate() {
        let field = format!("vacuum.robots[{index}]");
        require_url_hygiene(
            Some(robot.device_base_url.as_str()),
            &format!("{field}.device_base_url"),
        )?;
        if !section.enabled {
            continue;
        }
        require_adapter_name(&robot.name, &format!("{field}.name"), adapter_names)?;
        require_owned_prefix_outside_reserved(&robot.owned_prefix, &format!("{field}.owned_prefix"))?;
        require_wrath_path(&robot.owned_prefix, &format!("{field}.owned_prefix"))?;
        if !prefixes.insert(robot.owned_prefix.trim().to_string()) {
            return Err(ConfigError::Validation(format!(
                "{field}.owned_prefix duplicates another vacuum robot prefix"
            )));
        }
        require_endpoint_url(
            &robot.device_base_url,
            &format!("{field}.device_base_url"),
        )?;
        // The Adapter resolves every relative request against this origin, so it must be an
        // origin: a path, query or fragment would silently change every request target.
        let url = url::Url::parse(robot.device_base_url.trim()).map_err(|err| {
            ConfigError::Validation(format!("{field}.device_base_url is not a valid URL: {err}"))
        })?;
        if !url.path().is_empty() && url.path() != "/" {
            return Err(ConfigError::Validation(format!(
                "{field}.device_base_url must be an origin, without a path"
            )));
        }
        if robot.poll_interval_secs == 0
            || robot.request_timeout_secs == 0
            || robot.connect_timeout_secs == 0
        {
            return Err(ConfigError::Validation(format!(
                "{field} poll_interval_secs, request_timeout_secs and connect_timeout_secs must all be greater than zero"
            )));
        }
        require_strictly_local_cidrs(&format!("{field}.allowed_cidrs"), &robot.allowed_cidrs)?;
    }
    if section.enabled && section.robots.is_empty() {
        return Err(ConfigError::Validation(
            "vacuum.robots must not be empty when the vacuum Adapter is enabled".to_string(),
        ));
    }
    if section.robots.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "vacuum.robots must declare at most {MAX_DECLARED_DEVICES} robots"
        )));
    }
    Ok(())
}

fn validate_ups_section(
    section: &UpsSection,
    adapter_names: &mut HashSet<String>,
) -> Result<(), ConfigError> {
    if !section.enabled {
        return Ok(());
    }
    require_adapter_name(&section.name, "ups.name", adapter_names)?;
    require_owned_prefix_outside_reserved(&section.owned_prefix, "ups.owned_prefix")?;
    require_wrath_path(&section.owned_prefix, "ups.owned_prefix")?;
    if section.targets.is_empty() {
        return Err(ConfigError::Validation(
            "ups.targets must not be empty when the UPS Adapter is enabled".to_string(),
        ));
    }
    if section.targets.len() > MAX_DECLARED_DEVICES {
        return Err(ConfigError::Validation(format!(
            "ups.targets must declare at most {MAX_DECLARED_DEVICES} data servers"
        )));
    }
    let mut seen: HashSet<String> = HashSet::new();
    for (index, target) in section.targets.iter().enumerate() {
        let field = format!("ups.targets[{index}]");
        require_non_empty(target, &field)?;
        let trimmed = target.trim();
        // The Adapter never resolves a name, so a target must already be an address literal.
        let (host, port) = match trimmed.rsplit_once(':') {
            Some((host, port)) => {
                let port: u16 = port.parse().map_err(|_| {
                    ConfigError::Validation(format!("{field} port is not a number"))
                })?;
                (host, port)
            }
            None => (trimmed, wrath_adapter_ups::NUT_DEFAULT_PORT),
        };
        if !wrath_adapter_ups::is_local_host(host) {
            return Err(ConfigError::Validation(format!(
                "{field} must be a private, loopback or link-local address literal"
            )));
        }
        if port == 0 {
            return Err(ConfigError::Validation(format!(
                "{field} port must be greater than zero"
            )));
        }
        if !seen.insert(format!("{host}:{port}")) {
            return Err(ConfigError::Validation(format!(
                "{field} duplicates another declared data server"
            )));
        }
    }
    if section.poll_interval_secs == 0
        || section.connect_timeout_secs == 0
        || section.discovery_wait_secs == 0
    {
        return Err(ConfigError::Validation(
            "ups poll_interval_secs, connect_timeout_secs and discovery_wait_secs must all be greater than zero".to_string(),
        ));
    }
    require_strictly_local_cidrs("ups.allowed_cidrs", &section.allowed_cidrs)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_lookup(name: &str) -> Option<String> {
        match name {
            "WRATH_ROOT_TOKEN" => Some("test-root-token".to_string()),
            "WRATH_VAULT_PASSPHRASE" => Some("correct horse battery".to_string()),
            "BUS_ID" => Some("home".to_string()),
            _ => None,
        }
    }

    fn minimal_toml(extra: &str) -> String {
        format!("[daemon]\nbus_id = \"home\"\n{extra}")
    }

    #[test]
    fn integration_checks_skip_enabled_backup_and_error_logs() {
        let config = DaemonConfig::parse_unvalidated(
            "[backup]\nenabled = true\n[error_logs]\nenabled = true\n[nest]\nenabled = true\n",
            |_| None,
        ).unwrap();
        let mut fields = Vec::new();
        walk_enabled(&config, &mut |field, _| {
            fields.push(field.to_owned());
            true
        });
        assert!(fields.iter().any(|field| field == "nest.secret_handle"));
        for section in ["backup.", "error_logs."] {
            assert!(!fields.iter().any(|field| field.starts_with(section)), "{fields:?}");
        }
    }

    #[test]
    fn allowed_hosts_name_the_hub_and_anything_else_is_refused() {
        assert!(DaemonConfig::default().daemon.allowed_hosts.is_empty());
        let listed = minimal_toml(
            "allowed_hosts = [\"wrath.home.arpa\", \"hub.example.com:443\", \"192.168.1.20\"]\n",
        );
        let config = DaemonConfig::from_toml_str_with_env(&listed, |_| None).expect("valid");
        assert_eq!(
            config.daemon.allowed_hosts,
            ["wrath.home.arpa", "hub.example.com:443", "192.168.1.20"]
        );
        let policy = config.daemon.host_policy().expect("policy");
        assert!(policy.allows_host("wrath.home.arpa", Some(8787)));
        assert!(!policy.allows_host("evil.example", Some(8787)));

        for bad in ["https://hub.example.com", "hub.example.com/app", "*.example.com", ""] {
            let toml = minimal_toml(&format!("allowed_hosts = [\"{bad}\"]\n"));
            let err = DaemonConfig::from_toml_str_with_env(&toml, |_| None)
                .expect_err("an entry that is not a host name is refused");
            assert!(err.to_string().contains("daemon.allowed_hosts"), "{err}");
        }
    }

    /// The default posture: a hub binds localhost/LAN only, is never internet-exposed, and
    /// makes no relay connection out of the box.
    ///
    /// LAN-only is still authenticated — every request carries a capability token and is checked
    /// against the `wrath-core` grant table — so the daemon never needs a public listener.
    #[test]
    fn the_default_config_binds_loopback_only_and_has_no_relay() {
        let config = DaemonConfig::default();

        // The hub's own API binds loopback, never a routable address.
        let bind = config.daemon.bind_addr;
        assert!(
            bind.ip().is_loopback(),
            "the daemon must bind loopback by default, got {bind}"
        );
        assert_eq!(
            bind,
            SocketAddr::from(([127, 0, 0, 1], DEFAULT_BIND_PORT)),
            "the default bind address must be 127.0.0.1"
        );
        assert!(
            !bind.ip().is_unspecified(),
            "the daemon must never bind 0.0.0.0 by default"
        );

        // The LAN-facing Apple Home listener is opt-in.
        assert!(config.homekit.is_none());
        assert!(!HomeKitSection::default().enabled);

        // There is no relay section at all, so there is nothing to enable and no outbound relay
        // connection is ever made: the document is `deny_unknown_fields`, so a `[relay]` table
        // is rejected rather than silently ignored or quietly honoured.
        let with_relay = minimal_toml("[relay]\nenabled = true\nrelay_url = \"wss://relay.example\"\n");
        assert!(
            DaemonConfig::from_toml_str_with_env(&with_relay, |_| None).is_err(),
            "a relay section must not exist in the daemon config: remote access is opt-in in \
             wrath-relay, not a daemon setting"
        );

        // And there is no UPnP / port-forwarding knob to turn on either.
        for forbidden in ["[upnp]", "[port_forward]", "[port_forwarding]"] {
            let raw = minimal_toml(&format!("{forbidden}\nenabled = true\n"));
            assert!(
                DaemonConfig::from_toml_str_with_env(&raw, |_| None).is_err(),
                "{forbidden} must not be a configuration surface"
            );
        }
    }

    #[test]
    fn expands_placeholders_and_defaults() {
        let expanded =
            expand_env_vars_with("a$$b/${X}/${Y:-fallback}/${EMPTY:-empty-default}", |name| {
                match name {
                    "X" => Some("ex".to_string()),
                    "EMPTY" => Some(String::new()),
                    _ => None,
                }
            })
            .expect("valid expansion");
        assert_eq!(expanded, "a$b/ex/fallback/empty-default");
    }

    #[test]
    fn leaves_lone_dollar_literal() {
        let expanded = expand_env_vars_with("cost is $5 and $", |_| None).expect("valid");
        assert_eq!(expanded, "cost is $5 and $");
    }

    #[test]
    fn missing_env_var_fails_closed() {
        let err = expand_env_vars_with("${MISSING_VAR}", |_| None).expect_err("must fail");
        assert!(matches!(err, ConfigError::MissingEnvVar(name) if name == "MISSING_VAR"));
    }

    #[test]
    fn empty_env_var_is_treated_as_missing() {
        let err =
            expand_env_vars_with("${EMPTY_VAR}", |_| Some(String::new())).expect_err("must fail");
        assert!(matches!(err, ConfigError::MissingEnvVar(name) if name == "EMPTY_VAR"));
    }

    #[test]
    fn rejects_malformed_placeholders() {
        for raw in ["${UNCLOSED", "${1BAD}", "${}", "${A-B}", "${A B}"] {
            let err = expand_env_vars_with(raw, |_| Some("x".to_string()))
                .expect_err("malformed placeholder must fail");
            assert!(
                matches!(err, ConfigError::InvalidEnvSyntax(_)),
                "unexpected error for {raw}: {err}"
            );
        }
    }

    #[test]
    fn env_values_cannot_inject_toml_syntax() {
        let injected = "home\"\n[vault]\nenabled = true\n#";
        let raw = "[daemon]\nbus_id = \"${BUS_ID}\"\n";
        let config = DaemonConfig::from_toml_str_with_env(raw, |name| {
            if name == "BUS_ID" {
                Some(injected.to_string())
            } else {
                None
            }
        })
        .expect("injection stays a value");

        assert_eq!(config.daemon.bus_id, injected);
        assert!(config.vault.is_none());
        assert_eq!(config.daemon.log_level, "info");
    }

    #[test]
    fn env_value_with_quotes_lands_in_target_field() {
        let hostile = "a\"b\\c\nd\te";
        let raw = "[daemon]\nbus_id = \"${BUS_ID}\"\n";
        let config = DaemonConfig::from_toml_str_with_env(raw, |name| {
            if name == "BUS_ID" {
                Some(hostile.to_string())
            } else {
                None
            }
        })
        .expect("value expansion");
        assert_eq!(config.daemon.bus_id, hostile);
    }

    #[test]
    fn rejects_plaintext_secrets() {
        let cases = [
            (
                "[daemon]\nroot_token = \"wrath_root_literal\"\n",
                "daemon.root_token",
            ),
            (
                "[vault]\npassphrase = \"hunter2hunter2\"\n",
                "vault.passphrase",
            ),
            ("[ha_bridge]\ntoken = \"abc123\"\n", "ha_bridge.token"),
            (
                "[hue]\napplication_key = \"abc123\"\n",
                "hue.application_key",
            ),
            ("[mqtt]\npassword = \"abc123\"\n", "mqtt.password"),
            ("[zigbee]\npassword = \"abc123\"\n", "zigbee.password"),
            (
                "[federation.edge]\nbearer_token = \"abc123\"\n",
                "federation.edge.bearer_token",
            ),
            (
                "[homekit]\nsetup_code = \"031-45-154\"\n",
                "homekit.setup_code",
            ),
        ];

        for (raw, expected_field) in cases {
            let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
                .expect_err("plaintext secret must be rejected");
            match err {
                ConfigError::PlaintextSecretInConfig { field } => {
                    assert_eq!(field, expected_field)
                }
                other => panic!("unexpected error for {expected_field}: {other}"),
            }
        }
    }

    #[test]
    fn rejects_defaulted_secret_placeholder() {
        let raw = "[vault]\npassphrase = \"${VAULT_PASS:-embedded-secret}\"\n";
        let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
            .expect_err("embedded default must be rejected");
        assert!(matches!(
            err,
            ConfigError::PlaintextSecretInConfig { field } if field == "vault.passphrase"
        ));
    }

    #[test]
    fn integration_secret_fields_accept_vault_handles() {
        for raw in [
            "[ha_bridge]\nenabled = true\nws_url = \"ws://127.0.0.1:8123\"\ntoken = \"secret://ha.home.access_token\"\n",
            "[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"secret://hue.home.application_key\"\n",
            "[mqtt]\nenabled = true\nhost = \"127.0.0.1\"\nusername = \"wrath\"\npassword = \"secret://adapters/mqtt/mqtt.home.password\"\n",
            "[homekit]\nenabled = true\nsetup_code = \"secret://homekit.bridge.setup_code\"\n",
        ] {
            let with_vault = format!("[vault]\nenabled = true\n{raw}");
            let config = DaemonConfig::from_toml_str_with_env(&with_vault, |_| None)
                .unwrap_or_else(|err| panic!("vault handle must be accepted: {err}\n{raw}"));
            drop(config);
        }
        // The hub's own secrets stay environment-only.
        for raw in [
            "[daemon]\nroot_token = \"secret://root\"\n",
            "[vault]\npassphrase = \"secret://vault\"\n",
            "[hue]\napplication_key = \"secret://a b\"\n",
        ] {
            assert!(matches!(
                DaemonConfig::from_toml_str_with_env(raw, |_| None),
                Err(ConfigError::PlaintextSecretInConfig { .. })
            ));
        }
        assert!(is_vault_handle("secret://name"));
        assert!(is_vault_handle("secret://adapters/hue/hue.home.application_key"));
        assert!(!is_vault_handle("secret://adapters/hue"));
        assert!(!is_vault_handle("secret://a/b"));
        assert!(!is_vault_handle("${ENV}"));
    }

#[test]
    fn a_secure_vidaa_television_needs_its_certificate_secret() {
        let tv = |extra: &str| {
            format!(
                "[vault]\nenabled = true\n[tv]\nenabled = true\nallowed_cidrs = [\"192.168.1.94/32\"]\n\
                 [[tv.televisions]]\nid = \"den\"\ndialect = \"vidaa\"\nhost = \"192.168.1.94\"\n{extra}"
            )
        };
        DaemonConfig::from_toml_str_with_env(&tv(""), |_| None).expect("a plain vidaa television");
        DaemonConfig::from_toml_str_with_env(
            &tv("secure = true\ntls_secret_handle = \"secret://tv-den-tls\"\n"),
            |_| None,
        )
        .expect("a secure vidaa television with its certificate");
        let err = DaemonConfig::from_toml_str_with_env(&tv("secure = true\n"), |_| None)
            .expect_err("a secure vidaa television without its certificate");
        assert!(err.to_string().contains("tls_secret_handle"), "{err}");
        let err = DaemonConfig::from_toml_str_with_env(
            &tv("tls_secret_handle = \"secret://tv-den-tls\"\n"),
            |_| None,
        )
        .expect_err("certificates for a television that is not reached encrypted");
        assert!(err.to_string().contains("only used by a secure vidaa television"), "{err}");
        let err = DaemonConfig::from_toml_str_with_env(&tv("pairing_code = \"1234\"\n"), |_| None)
            .expect_err("a pairing code is asked for, never configured");
        assert!(err.to_string().contains("pairing_code"), "{err}");
    }

    #[test]
    fn hue_pinned_certificate_secret_must_be_a_vault_handle() {
        let valid = "[vault]\nenabled = true\n[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"secret://hue.home.application_key\"\npinned_ca_secret = \"secret://adapters/hue/hue.home.bridge_cert_pem\"\n";
        let config = DaemonConfig::from_toml_str_with_env(valid, |_| None)
            .expect("a pinned certificate handle is accepted");
        assert_eq!(
            config
                .hue
                .as_ref()
                .and_then(|hue| hue.pinned_ca_secret.as_deref()),
            Some("secret://adapters/hue/hue.home.bridge_cert_pem")
        );

        let invalid = "[vault]\nenabled = true\n[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"secret://hue.home.application_key\"\npinned_ca_secret = \"hue.home.bridge_cert_pem\"\n";
        let err = DaemonConfig::from_toml_str_with_env(invalid, |_| None)
            .expect_err("a bare name is not a vault handle");
        assert!(
            err.to_string()
                .contains("hue.pinned_ca_secret must be a secret:// vault handle"),
            "{err}"
        );
    }

    #[test]
    fn rejects_unresolved_secret_reference_in_secret_fields() {
        for raw in [
            "[vault]\nenabled = true\npassphrase = \"secret://vault/main\"\n",
            "[daemon]\nroot_token = \"secret://principals/root-token-0123456789\"\n",
            "[ha_bridge]\nenabled = true\nws_url = \"ws://127.0.0.1:8123\"\ntoken = \"secret://ha/tok\"\n",
        ] {
            let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
                .expect_err("unresolved secret:// literal must be rejected on SECRET_FIELDS");
            assert!(
                matches!(err, ConfigError::PlaintextSecretInConfig { .. }),
                "expected PlaintextSecretInConfig, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_unknown_fields_and_insecure_defaults() {
        // Typo on a secret field must fail closed via deny_unknown_fields.
        let typo = "[daemon]\nroot-token = \"literal-secret\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(typo, |_| None).is_err());

        // Enabled Vault without passphrase is valid: the hub seals it with its own key file
        // (never an in-memory fallback).
        let no_vault_pass = "[vault]\nenabled = true\n";
        assert!(DaemonConfig::from_toml_str_with_env(no_vault_pass, |_| None).is_ok());

        // Enabled HomeKit without a setup_code is valid: the hub generates a strong code
        // and keeps it in the pairing store (no well-known default).
        let no_hk_code = "[homekit]\nenabled = true\n";
        assert!(DaemonConfig::from_toml_str_with_env(no_hk_code, |_| None).is_ok());

        // Well-known trivial HomeKit code via env var must also be rejected.
        let trivial_hk = "[homekit]\nenabled = true\nsetup_code = \"${HK_CODE}\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(trivial_hk, |k| {
            (k == "HK_CODE").then(|| "031-45-154".to_string())
        })
        .is_err());

        // Enabled MQTT with password but no username must fail closed.
        let mqtt_no_user =
            "[mqtt]\nenabled = true\nhost = \"127.0.0.1\"\npassword = \"${WRATH_ROOT_TOKEN}\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(mqtt_no_user, env_lookup).is_err());

        // Federation peer mount_prefix = "/" must be rejected.
        let root_peer = "[federation.hub]\nenabled = true\n[[federation.hub.peers]]\nprincipal = \"/principals/p1\"\nmount_prefix = \"/\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(root_peer, |_| None).is_err());
    }

    #[test]
    fn accepts_env_placeholder_secrets() {
        let raw = "[daemon]\nroot_token = \"${WRATH_ROOT_TOKEN}\"\n[vault]\npassphrase = \"${WRATH_VAULT_PASSPHRASE}\"\n";
        let config =
            DaemonConfig::from_toml_str_with_env(raw, env_lookup).expect("placeholders expand");
        assert_eq!(config.daemon.root_token.as_deref(), Some("test-root-token"));
        assert_eq!(
            config.vault.as_ref().and_then(|v| v.passphrase.as_deref()),
            Some("correct horse battery")
        );
    }

    #[test]
    fn missing_secret_env_var_fails_closed() {
        let raw = "[daemon]\nroot_token = \"${UNSET_ROOT_TOKEN}\"\n";
        let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
            .expect_err("unset secret placeholder must fail");
        assert!(matches!(
            err,
            ConfigError::MissingEnvVarInField { var, field }
                if var == "UNSET_ROOT_TOKEN" && field == "daemon.root_token"
        ));
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let raw = r#"
[daemon]
root_token = "${WRATH_ROOT_TOKEN}"
[vault]
passphrase = "${WRATH_VAULT_PASSPHRASE}"
[ha_bridge]
token = "${WRATH_ROOT_TOKEN}"
[hue]
application_key = "${WRATH_ROOT_TOKEN}"
[mqtt]
password = "${WRATH_ROOT_TOKEN}"
[homekit]
setup_code = "${WRATH_ROOT_TOKEN}"
[federation.edge]
bearer_token = "${WRATH_ROOT_TOKEN}"
"#;
        let config = DaemonConfig::from_toml_str_with_env(raw, env_lookup).expect("valid config");
        let rendered = format!("{config:?}");

        assert!(!rendered.contains("test-root-token"), "{rendered}");
        assert!(!rendered.contains("correct horse battery"), "{rendered}");
        assert!(rendered.contains(REDACTED), "{rendered}");
    }

    #[test]
    fn default_template_is_valid() {
        let template = DaemonConfig::default_template("var/wrath");
        let config = DaemonConfig::from_toml_str_with_env(&template, env_lookup)
            .expect("template must parse and validate");
        assert_eq!(config.daemon.data_dir, PathBuf::from("var/wrath"));
        assert_eq!(config.daemon.state_db, PathBuf::from("var/wrath/state.db"));
        assert_eq!(config.daemon.root_token, None);
        assert!(config.vault.as_ref().is_some_and(|v| v.enabled && v.passphrase.is_none()));
        // A default install needs zero environment variables.
        DaemonConfig::from_toml_str_with_env(&template, |_| None)
            .expect("template needs no environment");
        assert!(!template.contains("${"));
    }

    #[test]
    fn default_template_escapes_data_dir() {
        let template = DaemonConfig::default_template("odd \"dir\"\\name");
        let config = DaemonConfig::from_toml_str_with_env(&template, env_lookup)
            .expect("escaped template must parse");
        assert_eq!(config.daemon.data_dir, PathBuf::from("odd \"dir\"\\name"));
    }

    #[test]
    fn rejects_invalid_sun_coordinates() {
        let raw = minimal_toml("[sun]\nenabled = false\nlatitude = 91.0\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("latitude out of range");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("latitude")));

        let raw = minimal_toml("[sun]\nenabled = false\nlongitude = -181.0\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("longitude out of range");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("longitude")));

        let raw = minimal_toml("[sun]\nenabled = false\nlatitude = nan\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None).expect_err("non-finite");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("latitude")));
    }

    #[test]
    fn rejects_empty_bus_id() {
        let raw = "[daemon]\nbus_id = \"   \"\n";
        let err = DaemonConfig::from_toml_str_with_env(raw, |_| None).expect_err("empty bus id");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("bus_id")));
    }

    #[test]
    fn rejects_invalid_flow_definition() {
        let raw = minimal_toml(
            r#"
[flows]
enabled = true
max_concurrent_requests = 4

[[flows.definitions]]
id = ""
enabled = true
[flows.definitions.trigger_route]
[flows.definitions.trigger_route.filter]
[flows.definitions.trigger_route.filter.target]
kind = "path_glob"
value = "/zones/**"
[flows.definitions.trigger_route.filter.schema]
kind = "any"
[[flows.definitions.emit_actions]]
kind = "emit_fact"
target_path = "/events/notify"
schema = "notification@1"
"#,
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("flow id must be rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("flow id")));
    }

    #[test]
    fn accepts_valid_flow_definition() {
        let raw = minimal_toml(
            r#"
[flows]
enabled = true
max_concurrent_requests = 4

[[flows.definitions]]
id = "notify"
enabled = true
[flows.definitions.trigger_route]
[flows.definitions.trigger_route.filter]
[flows.definitions.trigger_route.filter.target]
kind = "path_glob"
value = "/zones/**"
[flows.definitions.trigger_route.filter.schema]
kind = "any"
[[flows.definitions.emit_actions]]
kind = "emit_fact"
target_path = "/events/notify"
schema = "notification@1"
"#,
        );
        let config = DaemonConfig::from_toml_str_with_env(&raw, |_| None).expect("valid flow");
        assert_eq!(config.flows.definitions.len(), 1);
        assert_eq!(config.flows.definitions[0].id, "notify");
    }

    #[test]
    fn rejects_duplicate_flow_ids() {
        let flow = r#"
[[flows.definitions]]
id = "dup"
[flows.definitions.trigger_route]
[flows.definitions.trigger_route.filter]
[flows.definitions.trigger_route.filter.target]
kind = "path_glob"
value = "/zones/**"
[flows.definitions.trigger_route.filter.schema]
kind = "any"
[[flows.definitions.emit_actions]]
kind = "emit_fact"
target_path = "/events/dup"
schema = "notification@1"
"#;
        let raw = format!("[daemon]\nbus_id = \"home\"\n[flows]\nenabled = true\n{flow}{flow}");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("duplicate flow ids must fail");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("duplicate flow id"))
        );
    }

    #[test]
    fn rejects_aladdin_secret_handle_without_vault_reference() {
        let raw = minimal_toml(
            "[aladdin]\nenabled = true\napi_base_url = \"https://127.0.0.1:8443\"\nsecret_handle = \"plain-handle\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("aladdin secret handle must be a reference");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("secret_handle"))
        );
    }

    #[test]
    fn rejects_aladdin_api_key_handle_without_vault_reference() {
        let raw = minimal_toml(
            "[aladdin]\nenabled = true\napi_base_url = \"https://127.0.0.1:8443\"\napi_key_secret_handle = \"raw-partner-key\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("aladdin API-key handle must be a reference");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("api_key_secret_handle"))
        );
    }

    #[test]
    fn rejects_aladdin_confirmation_timing_that_can_never_confirm() {
        for body in [
            "confirm_timeout_secs = 0\n",
            "confirm_poll_interval_ms = 0\n",
            "confirm_timeout_secs = 2\nconfirm_poll_interval_ms = 5000\n",
        ] {
            let raw = minimal_toml(&format!(
                "[aladdin]\nenabled = true\napi_base_url = \"https://127.0.0.1:8443\"\n{body}"
            ));
            let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
                .expect_err("an unusable confirmation timing must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains("confirm_")),
                "unexpected error for {body:?}: {err:?}"
            );
        }
    }

    #[test]
    fn aladdin_startup_grace_parses_and_overrides_the_25_second_default() {
        let defaults = minimal_toml(
            "[vault]\nenabled = true\n[aladdin]\nenabled = true\napi_base_url = \"https://127.0.0.1:8443\"\n",
        );
        let config = DaemonConfig::from_toml_str_with_env(&defaults, |_| None)
            .expect("the default aladdin section is valid");
        assert_eq!(
            config.aladdin.expect("aladdin section").startup_grace_secs,
            25,
            "a real Genie door needs the UL-325 warning beep plus cloud polling lag"
        );

        let overridden = minimal_toml(
            "[vault]\nenabled = true\n[aladdin]\nenabled = true\napi_mode = \"genie_mobile\"\napi_base_url = \"https://127.0.0.1:8443\"\nstartup_grace_secs = 40\n",
        );
        let config = DaemonConfig::from_toml_str_with_env(&overridden, |_| None)
            .expect("an explicit startup grace is valid");
        assert_eq!(
            config.aladdin.expect("aladdin section").startup_grace_secs,
            40
        );
    }

    #[test]
    fn accepts_aladdin_genie_mobile_with_both_handles_and_friendly_paths() {
        let raw = minimal_toml(
            "[vault]\nenabled = true\n[aladdin]\nenabled = true\napi_mode = \"genie_mobile\"\napi_base_url = \"https://127.0.0.1:8443\"\nsecret_handle = \"secret://aladdin_token\"\napi_key_secret_handle = \"secret://aladdin_api_key\"\nowned_prefix = \"/home/aladdin/garage\"\ninitial_doors = [\"dev-1-1\"]\nconfirm_timeout_secs = 30\nconfirm_poll_interval_ms = 1000\nstartup_grace_secs = 20\n\n[aladdin.friendly_paths]\n\"dev-1-1\" = \"/home/aladdin/garage/garage_door\"\n",
        );
        let config = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect("a complete Genie mobile section is valid");
        let aladdin = config.aladdin.expect("aladdin section is present");
        assert_eq!(aladdin.api_mode, "genie_mobile");
        assert_eq!(
            aladdin.api_key_secret_handle.as_deref(),
            Some("secret://aladdin_api_key")
        );
        assert_eq!(aladdin.owned_prefix, "/home/aladdin/garage");
        assert_eq!(aladdin.confirm_timeout_secs, 30);
        assert_eq!(aladdin.confirm_poll_interval_ms, 1_000);
        assert_eq!(aladdin.startup_grace_secs, 20);
        assert_eq!(
            aladdin.friendly_paths.get("dev-1-1").map(String::as_str),
            Some("/home/aladdin/garage/garage_door")
        );
    }

    /// The message `check` and the hub print for an Aladdin section, or `None` when it is valid.
    fn aladdin_problem(body: &str) -> Option<String> {
        let raw = minimal_toml(&format!("[vault]\nenabled = true\n[aladdin]\nenabled = true\n{body}"));
        match DaemonConfig::from_toml_str_with_env(&raw, |_| None) {
            Ok(_) => None,
            Err(ConfigError::Validation(message)) => Some(message),
            Err(other) => panic!("unexpected error for {body:?}: {other:?}"),
        }
    }

    #[test]
    fn the_shipped_aladdin_secret_handle_is_a_name_the_vault_can_hold() {
        let handle = AladdinSection::default().secret_handle;
        assert_eq!(handle, "secret://aladdin_oauth");
        let name = handle.strip_prefix(SECRET_REFERENCE_PREFIX).expect("a secret:// handle");
        assert!(wrath_adapter_vault::is_valid_secret_name(name), "{handle}");
        // Enabled with only an address, the shipped handle passes the same rule the hub applies.
        assert_eq!(aladdin_problem("api_base_url = \"https://127.0.0.1:8443\"\n"), None);
    }

    #[test]
    fn rejects_an_aladdin_secret_handle_the_vault_cannot_hold() {
        for (body, field) in [
            ("secret_handle = \"secret://vault/aladdin\"\n", "aladdin.secret_handle"),
            ("secret_handle = \"secret://\"\n", "aladdin.secret_handle"),
            ("api_key_secret_handle = \"secret://adapters/aladdin/api-key\"\n", "aladdin.api_key_secret_handle"),
        ] {
            let message = aladdin_problem(&format!("api_base_url = \"https://127.0.0.1:8443\"\n{body}"))
                .unwrap_or_else(|| panic!("{body:?} must be refused"));
            assert!(message.contains(field), "{body:?}: {message}");
            assert!(message.contains("secret://aladdin_oauth"), "names a usable example: {message}");
        }
        // A section that is turned off is not started, so its handle is not checked as a name.
        let raw = minimal_toml("[aladdin]\nenabled = false\nsecret_handle = \"secret://adapters/aladdin/cloud-token\"\n");
        DaemonConfig::from_toml_str_with_env(&raw, |_| None).expect("a section that is off is not started");
    }

    #[test]
    fn rejects_an_aladdin_api_mode_the_hub_does_not_speak() {
        let message = aladdin_problem("api_mode = \"genie\"\napi_base_url = \"https://127.0.0.1:8443\"\n")
            .expect("an unknown api_mode must be refused");
        assert!(message.contains("aladdin.api_mode"), "{message}");
        for mode in ["legacy_rest", "genie_oauth2", "genie_mobile"] {
            assert!(message.contains(mode), "lists {mode}: {message}");
        }
        for mode in ["legacy_rest", "GENIE_MOBILE", "genie_oauth2"] {
            assert_eq!(
                aladdin_problem(&format!("api_mode = \"{mode}\"\napi_base_url = \"https://127.0.0.1:8443\"\n")),
                None,
                "{mode}"
            );
        }
    }

    #[test]
    fn a_genie_aladdin_section_must_allow_the_host_it_talks_to() {
        for mode in ["genie_oauth2", "genie_mobile"] {
            let base = format!("api_mode = \"{mode}\"\napi_base_url = \"https://api.genie.test/v1\"\n");
            let missing = aladdin_problem(&base).expect("a cloud address with no allowed_hosts is refused");
            assert!(missing.contains("aladdin.allowed_hosts"), "{missing}");
            assert!(missing.contains("api.genie.test"), "names the host to add: {missing}");

            let other = aladdin_problem(&format!("{base}allowed_hosts = [\"auth.genie.test\"]\n"))
                .expect("allowed_hosts that leave out the address's host are refused");
            assert!(other.contains("aladdin.allowed_hosts"), "{other}");
            assert!(other.contains("api.genie.test"), "{other}");

            assert_eq!(aladdin_problem(&format!("{base}allowed_hosts = [\"api.genie.test\"]\n")), None);
            assert_eq!(aladdin_problem(&format!("{base}allowed_hosts = [\"*.genie.test\"]\n")), None);
            // A loopback test endpoint is reached without allowed_hosts, as the hub does.
            assert_eq!(
                aladdin_problem(&format!("api_mode = \"{mode}\"\napi_base_url = \"https://127.0.0.1:8443\"\n")),
                None
            );
        }
        // An address the hub cannot read is named.
        let unreadable = aladdin_problem("api_mode = \"genie_mobile\"\napi_base_url = \"not a url\"\nallowed_hosts = [\"api.genie.test\"]\n")
            .expect("an unreadable address is refused");
        assert!(unreadable.contains("aladdin.api_base_url"), "{unreadable}");
    }

    #[test]
    fn an_aladdin_cloud_address_must_use_https() {
        let message = aladdin_problem(
            "api_mode = \"genie_oauth2\"\napi_base_url = \"http://api.genie.test\"\nallowed_hosts = [\"api.genie.test\"]\n",
        )
        .expect("plain http to a cloud host is refused");
        assert!(message.contains("aladdin.api_base_url"), "{message}");
        assert!(message.contains("https://"), "{message}");
    }

    #[test]
    fn aladdin_confirmation_fits_inside_the_time_clients_wait() {
        let base = "api_base_url = \"https://127.0.0.1:8443\"\n";
        let message = aladdin_problem(&format!("{base}confirm_timeout_secs = 61\n"))
            .expect("a confirmation longer than 60 seconds is refused");
        assert!(message.contains("aladdin.confirm_timeout_secs"), "{message}");
        assert!(message.contains("60"), "{message}");
        assert_eq!(aladdin_problem(&format!("{base}confirm_timeout_secs = 60\n")), None);
    }

    #[test]
    fn rejects_aladdin_owned_prefix_inside_a_reserved_tree() {
        let raw = minimal_toml(
            "[aladdin]\nenabled = true\napi_base_url = \"https://127.0.0.1:8443\"\nowned_prefix = \"/adapters/aladdin\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("a reserved owned prefix must be refused");
        assert!(
            matches!(&err, ConfigError::Validation(message) if message.contains("owned_prefix")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_non_absolute_owned_prefix() {
        let raw = minimal_toml(
            "[mqtt]\nenabled = true\nhost = \"192.168.1.40\"\nport = 1883\nclient_id = \"wrath\"\nusername = \"wrath\"\npassword = \"${WRATH_ROOT_TOKEN}\"\nowned_prefix = \"mqtt\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw, env_lookup)
            .expect_err("owned prefix must be absolute");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("owned_prefix"))
        );
    }

    #[test]
    fn load_reads_from_disk() {
        let dir = std::env::temp_dir().join(format!(
            "wrath-config-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("wrath.toml");
        std::fs::write(&path, "[daemon]\nbus_id = \"disk\"\n").expect("write config");

        let config = DaemonConfig::load(&path).expect("load config");
        assert_eq!(config.daemon.bus_id, "disk");

        std::fs::remove_dir_all(&dir).expect("clean temp dir");
    }

    #[test]
    fn load_missing_file_reports_io_error() {
        let path = PathBuf::from("this-file-does-not-exist/wrath.toml");
        let err = DaemonConfig::load(&path).expect_err("missing file must fail");
        assert!(matches!(err, ConfigError::Io { .. }));
    }

    fn secret_env_lookup(name: &str) -> Option<String> {
        match name {
            "WRATH_ROOT_TOKEN" => Some("test-root-token".to_string()),
            "WRATH_HA_CODE" => Some("482-91-753".to_string()),
            "WRATH_ESP_KEY" => Some("esphome-encryption-key".to_string()),
            "WRATH_WEBHOOK_SECRET" => Some("webhook-hmac-secret".to_string()),
            "WRATH_BACKUP_PASSPHRASE" => Some("unit-test-backup-passphrase".to_string()),
            "WRATH_CAMERA_PASSWORD" => Some("unit-test-camera-password".to_string()),
            "WRATH_WEAK_PASSPHRASE" => Some("   ".to_string()),
            _ => None,
        }
    }

    /// A home has several cameras: the one camera a file always had keeps its old name, and
    /// each further camera runs under its own.
    #[test]
    fn several_cameras_are_accepted_each_with_its_own_name() {
        let body = "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/porch\"\nsource_id = \"porch\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.30/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.30/32\"]\n\n[[camera.cameras]]\nname = \"camera-garden\"\npath = \"/cameras/garden\"\nsource_id = \"garden\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.31/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.31/32\"]\n";
        let config = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
            .expect("two cameras, each with its own name, are accepted");
        let cameras = &config.camera.as_ref().expect("camera section").cameras;
        let names: Vec<&str> = cameras.iter().map(CameraDevice::adapter_name).collect();
        assert_eq!(names, ["wrath-adapter-camera", "camera-garden"]);
    }

    #[test]
    fn safety_profile_side_by_side_readonly_requires_read_only_bridge() {
        let raw = r#"
[daemon]
bus_id = "home"
safety_profile = "side_by_side_readonly"

[ha_bridge]
enabled = true
ws_url = "ws://192.0.2.10:8123/api/websocket"
token = "${WRATH_ROOT_TOKEN}"
owned_prefix = "/adapters/ha-bridge"
"#;

        // The default `read_only = true` is accepted under the readonly profile.
        let config =
            DaemonConfig::from_toml_str_with_env(raw, secret_env_lookup).expect("read-only ok");
        assert_eq!(
            config.daemon.safety_profile,
            SafetyProfile::SideBySideReadonly
        );
        assert!(config.ha_bridge.as_ref().is_some_and(|b| b.read_only));

        // Explicitly enabling writes must be refused by the readonly profile.
        let writable = format!("{raw}read_only = false\n");
        let err = DaemonConfig::from_toml_str_with_env(&writable, secret_env_lookup)
            .expect_err("side_by_side_readonly must refuse a writable bridge");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("ha_bridge.read_only"))
        );

        // Opting in explicitly stays valid under the same profile.
        let explicit_readonly = format!("{raw}read_only = true\n");
        DaemonConfig::from_toml_str_with_env(&explicit_readonly, secret_env_lookup)
            .expect("explicit read_only = true is accepted");
    }

    /// One enabled write/actuating section per case, on top of the readonly
    /// profile. Each would validate under `standard`; only the profile must
    /// reject it.
    const WRITE_ADAPTER_SECTIONS: &[(&str, &str)] = &[
        ("flows", "[flows]\nenabled = true\n"),
        (
            "hue",
            "[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"${WRATH_ROOT_TOKEN}\"\n",
        ),
        (
            "lutron",
            "[lutron]\nenabled = true\nhost = \"192.0.2.12\"\n",
        ),
        ("insteon", "[insteon]\nenabled = true\n"),
        (
            "homekit",
            "[homekit]\nenabled = true\nsetup_code = \"${WRATH_HA_CODE}\"\n",
        ),
        (
            "homekit_controller",
            "[homekit_controller]\nenabled = true\ntarget = \"192.0.2.31:51827\"\n",
        ),
        ("mqtt", "[mqtt]\nenabled = true\nhost = \"192.0.2.20\"\n"),
        ("esphome", "[esphome]\nenabled = true\nhost = \"192.0.2.41\"\n"),
        (
            "zwave",
            "[zwave]\nenabled = true\nserver_url = \"ws://192.0.2.50:3000\"\n",
        ),
        (
            "matter",
            "[matter]\nenabled = true\nws_url = \"ws://192.0.2.51:5580/ws\"\n",
        ),
        (
            "aladdin",
            "[aladdin]\nenabled = true\napi_base_url = \"https://192.0.2.30\"\n",
        ),
        ("federation.hub", "[federation.hub]\nenabled = true\n"),
        (
            "federation.edge",
            "[federation.edge]\nenabled = true\nhub_url = \"wss://192.0.2.40:8443/v1/federation\"\nbearer_token = \"${WRATH_ROOT_TOKEN}\"\n",
        ),
        ("config", "[config]\nenabled = true\n"),
        (
            "backup",
            "[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
        ),
        (
            "helpers",
            "[helpers]\nenabled = true\nowned_prefix = \"/helpers\"\n\n[[helpers.input_booleans]]\npath = \"/helpers/inputs/unit\"\nname = \"Unit\"\n",
        ),
        (
            "shelly",
            "[shelly]\nenabled = true\n\n[[shelly.devices]]\nname = \"unit-relay\"\nfamily = \"switch\"\ndevice_base_url = \"http://192.168.0.20\"\nowned_prefix = \"/shelly/unit-relay\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "media",
            "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\n",
        ),
        (
            "camera",
            "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/unit\"\nsource_id = \"unit-cam\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.30/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "voice",
            "[voice]\nenabled = true\n\n[[voice.satellites]]\npath = \"/voice/satellites/unit\"\nroom = \"unit\"\nwake_word = \"wrath\"\n\n[voice.stt]\nendpoint = \"http://127.0.0.1:9000/v1/transcribe\"\nallowed_cidrs = [\"127.0.0.1/32\"]\n\n[voice.intent]\n\n[[voice.intent.targets]]\npath = \"/rooms/unit/lamp\"\nkind = \"switch\"\naliases = [\"unit lamp\"]\nrequest_schema = \"switch@1\"\nsafety = \"standard\"\n\n[voice.tts]\nendpoint = \"http://127.0.0.1:9001/v1/synthesize\"\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
        ),
        (
            "zigbee",
            "[zigbee]\nenabled = true\nhost = \"192.0.2.60\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[zigbee.declared_devices]]\nfriendly_name = \"unit-lamp\"\ncapabilities = [\"switch\", \"brightness\"]\n",
        ),
        (
            "sonos",
            "[sonos]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[sonos.speakers]]\nid = \"RINCON_0000000000001400\"\nhost = \"192.168.0.70\"\n",
        ),
        (
            "tplink",
            "[tplink]\nenabled = true\n\n[[tplink.devices]]\nname = \"unit-plug\"\ntransport = \"kasa\"\nhost = \"192.168.0.71\"\nowned_prefix = \"/tplink/unit-plug\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "wled",
            "[wled]\nenabled = true\n\n[[wled.devices]]\nname = \"unit-strip\"\ndevice_base_url = \"http://192.168.0.72\"\nowned_prefix = \"/wled/unit-strip\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "lifx",
            "[lifx]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "appletv",
            "[appletv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[appletv.devices]]\nid = \"unit-appletv\"\nhost = \"192.168.0.80\"\n",
        ),
        (
            "cast",
            "[cast]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[cast.receivers]]\nid = \"unit-cast\"\nhost = \"192.168.0.81\"\n",
        ),
        (
            "tv",
            "[tv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[tv.televisions]]\nid = \"unit-tv\"\ndialect = \"roku\"\nhost = \"192.168.0.82\"\n",
        ),
        (
            "tuya",
            "[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[tuya]\nenabled = true\n\n[[tuya.devices]]\nname = \"unit-tuya\"\nowned_prefix = \"/tuya/unit\"\nhost = \"192.168.0.85\"\nversion = \"3.3\"\nsecret_handle = \"secret://tuya-unit\"\ndp_map = \"{\\\"bindings\\\":[{\\\"dp\\\":1,\\\"surface\\\":\\\"switch\\\"}]}\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "ev",
            "[ev]\nenabled = true\n\n[[ev.chargers]]\nname = \"unit-ev\"\nowned_prefix = \"/ev/unit\"\ntransport = \"openevse\"\nhost = \"192.168.0.86\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "irrigation",
            "[irrigation]\nenabled = true\n\n[[irrigation.controllers]]\nname = \"unit-irrigation\"\nowned_prefix = \"/irrigation/unit\"\nhost = \"192.168.0.87\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "vacuum",
            "[vacuum]\nenabled = true\n\n[[vacuum.robots]]\nname = \"unit-vacuum\"\nowned_prefix = \"/vacuum/unit\"\ndevice_base_url = \"http://192.168.0.88\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "alarm",
            "[alarm]\nenabled = true\nname = \"unit-alarm\"\nowned_prefix = \"/security\"\n",
        ),
        (
            "adaptive_lighting",
            "[adaptive_lighting]\nenabled = true\nname = \"unit-adaptive\"\nowned_prefix = \"/adaptive\"\n\n[[adaptive_lighting.zones]]\nname = \"living\"\n\n[[adaptive_lighting.zones.lights]]\npath = \"/lights/lamp\"\n",
        ),
        (
            "scheduler",
            "[scheduler]\nenabled = true\nname = \"unit-scheduler\"\nowned_prefix = \"/automation\"\n",
        ),
    ];

    /// A Vault-enabled base document every Wave 2 section is layered onto.
    const WAVE_TWO_BASE: &str = "[daemon]\nbus_id = \"home\"\nsafety_profile = \"standard\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n";

    #[test]
    fn wave_two_sections_parse_and_validate() {
        let cases = [
            (
                "appletv",
                "[appletv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[appletv.devices]]\nid = \"unit-appletv\"\nhost = \"192.168.0.80\"\nsecret_handle = \"secret://appletv-unit\"\n",
            ),
            (
                "cast",
                "[cast]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[cast.receivers]]\nid = \"unit-cast\"\nhost = \"192.168.0.81\"\n",
            ),
            (
                "unifi",
                "[unifi]\nenabled = true\nconsole_host = \"192.168.0.90\"\nallowed_cidrs = [\"192.168.0.0/16\"]\nsecret_handle = \"secret://unifi-console\"\n\n[[unifi.tracked_clients]]\nmac = \"00:11:22:33:44:55\"\nperson = \"unit\"\n",
            ),
            ("ble", "[ble]\nenabled = true\n"),
            (
                "tv",
                "[tv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[tv.televisions]]\nid = \"unit-tv\"\ndialect = \"webos\"\nhost = \"192.168.0.82\"\nsecure = true\nsecret_handle = \"secret://tv-unit\"\n",
            ),
        ];

        for (section, body) in cases {
            let raw = format!("{WAVE_TWO_BASE}\n{body}");
            let config = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .unwrap_or_else(|err| panic!("[{section}] must validate: {err}"));
            match section {
                "appletv" => {
                    let appletv = config.appletv.expect("appletv section");
                    assert!(appletv.enabled);
                    assert_eq!(appletv.devices.len(), 1);
                    assert_eq!(
                        appletv.devices[0].airplay_port,
                        wrath_adapter_appletv::DEFAULT_AIRPLAY_PORT
                    );
                    // The handle is a name; the redacting Debug never prints a value.
                    assert!(format!("{appletv:?}").contains("AppleTvSection"));
                }
                "cast" => {
                    let cast = config.cast.expect("cast section");
                    assert_eq!(cast.receivers.len(), 1);
                    assert!(!cast.receivers[0].plaintext);
                }
                "unifi" => {
                    let unifi = config.unifi.expect("unifi section");
                    assert_eq!(unifi.auth_kind, "api_key");
                    assert_eq!(unifi.tracked_clients.len(), 1);
                    // A redacting Debug must never print the handle itself.
                    let rendered = format!("{unifi:?}");
                    assert!(rendered.contains(REDACTED), "{rendered}");
                    assert!(!rendered.contains("secret://unifi-console"), "{rendered}");
                }
                "ble" => {
                    let ble = config.ble.expect("ble section");
                    assert_eq!(
                        ble.bus_source_glob.as_deref(),
                        Some(wrath_adapter_ble::DEFAULT_BUS_SOURCE_GLOB)
                    );
                }
                "tv" => {
                    let tv = config.tv.expect("tv section");
                    assert_eq!(tv.televisions.len(), 1);
                    assert!(tv.televisions[0].secure);
                }
                other => panic!("unhandled section {other}"),
            }
        }
    }

    #[test]
    fn unifi_integration_api_requires_a_console_and_api_key() {
        let mut section = UnifiSection {
            enabled: true,
            console_host: "console.local".into(),
            secret_handle: Some("secret://unifi-console".into()),
            integration_api: true,
            ..UnifiSection::default()
        };
        validate_unifi_section(&section, &mut HashSet::new()).expect("UniFi OS with an API key");
        for (legacy, auth) in [
            (true, "api_key"),
            (false, "password"),
            (false, "session_cookie"),
            (false, "bearer"),
        ] {
            section.legacy_network_api = legacy;
            section.auth_kind = auth.into();
            let err = validate_unifi_section(&section, &mut HashSet::new())
                .expect_err("incompatible integration API settings");
            assert!(err.to_string().contains("unifi.integration_api"), "{err}");
        }
    }

    #[test]
    fn wave_two_sections_reject_unsafe_values() {
        let cases = [
            // A public host is not a local device.
            (
                "[appletv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[appletv.devices]]\nid = \"unit\"\nhost = \"8.8.8.8\"\n",
                "appletv.devices[0].host",
            ),
            // A device id that is not one safe path segment.
            (
                "[appletv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[appletv.devices]]\nid = \"../etc\"\nhost = \"192.168.0.80\"\n",
                "appletv.devices[0].id",
            ),
            // A non-local egress CIDR would widen the Adapter's reach.
            (
                "[cast]\nenabled = true\nallowed_cidrs = [\"0.0.0.0/0\"]\n\n[[cast.receivers]]\nid = \"unit\"\nhost = \"192.168.0.81\"\n",
                "cast.allowed_cidrs",
            ),
            // A plaintext Cast socket is refused anywhere but loopback.
            (
                "[cast]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[cast.receivers]]\nid = \"unit\"\nhost = \"192.168.0.81\"\nplaintext = true\n",
                "cast.receivers[0].plaintext",
            ),
            // A console outside the LAN is refused.
            (
                "[unifi]\nenabled = true\nconsole_host = \"8.8.8.8\"\nallowed_cidrs = [\"192.168.0.0/16\"]\nsecret_handle = \"secret://unifi-console\"\n",
                "unifi.console_host",
            ),
            // An unknown auth kind is refused rather than guessed at.
            (
                "[unifi]\nenabled = true\nconsole_host = \"192.168.0.90\"\nallowed_cidrs = [\"192.168.0.0/16\"]\nauth_kind = \"basic\"\nsecret_handle = \"secret://unifi-console\"\n",
                "unifi.auth_kind",
            ),
            // An unknown dialect is refused rather than guessed at.
            (
                "[tv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[tv.televisions]]\nid = \"unit\"\ndialect = \"vizio\"\nhost = \"192.168.0.82\"\n",
                "tv.televisions[0].dialect",
            ),
            // Roku has no TLS port, so asking for one could never work.
            (
                "[tv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[tv.televisions]]\nid = \"unit\"\ndialect = \"roku\"\nhost = \"192.168.0.82\"\nsecure = true\n",
                "tv.televisions[0].secure",
            ),
            // A bus glob the bus would refuse.
            (
                "[ble]\nenabled = true\nbus_source_glob = \"ble/raw/**\"\n",
                "ble.bus_source_glob",
            ),
        ];

        for (body, fragment) in cases {
            let raw = format!("{WAVE_TWO_BASE}\n{body}");
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("an unsafe Wave 2 value must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains(fragment)),
                "expected {fragment:?} for {body:?}, got {err}"
            );
        }
    }

    #[test]
    fn wave_two_secret_handles_must_be_opaque_vault_references() {
        // A raw credential in the file is refused even when the section is disabled, exactly
        // like every other handle field.
        for (body, fragment) in [
            (
                "[appletv]\nenabled = false\n\n[[appletv.devices]]\nid = \"unit\"\nhost = \"192.168.0.80\"\nsecret_handle = \"hunter2\"\n",
                "appletv.devices[0].secret_handle",
            ),
            (
                "[unifi]\nenabled = false\nsecret_handle = \"hunter2\"\n",
                "unifi.secret_handle",
            ),
            (
                "[tv]\nenabled = false\n\n[[tv.televisions]]\nid = \"unit\"\ndialect = \"roku\"\nhost = \"192.168.0.82\"\nsecret_handle = \"hunter2\"\n",
                "tv.televisions[0].secret_handle",
            ),
            // A handle with a path separator is not a flat Vault secret name.
            (
                "[unifi]\nenabled = false\nsecret_handle = \"secret://adapters/unifi/token\"\n",
                "unifi.secret_handle",
            ),
        ] {
            let raw = format!("{WAVE_TWO_BASE}\n{body}");
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a raw or non-flat secret handle must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains(fragment)),
                "expected {fragment:?} for {body:?}, got {err}"
            );
        }
    }

    #[test]
    fn wave_two_secret_handles_require_an_enabled_vault() {
        // No [vault] at all: every declared handle must fail closed rather than booting an
        // Adapter whose credential can never resolve.
        for (body, fragment) in [
            (
                "[appletv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[appletv.devices]]\nid = \"unit\"\nhost = \"192.168.0.80\"\nsecret_handle = \"secret://appletv-unit\"\n",
                "appletv.devices[].secret_handle",
            ),
            (
                "[unifi]\nenabled = true\nconsole_host = \"192.168.0.90\"\nallowed_cidrs = [\"192.168.0.0/16\"]\nsecret_handle = \"secret://unifi-console\"\n",
                "unifi.secret_handle",
            ),
            (
                "[tv]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[tv.televisions]]\nid = \"unit\"\ndialect = \"roku\"\nhost = \"192.168.0.82\"\nsecret_handle = \"secret://tv-unit\"\n",
                "tv.televisions[].secret_handle",
            ),
        ] {
            let raw = format!(
                "[daemon]\nbus_id = \"home\"\nsafety_profile = \"standard\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n{body}"
            );
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a secret handle without a Vault must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message)
                    if message.contains(fragment) && message.contains("[vault]")),
                "expected {fragment:?} for {body:?}, got {err}"
            );
        }
    }

    #[test]
    fn side_by_side_readonly_rejects_every_write_adapter() {
        for (section, body) in WRITE_ADAPTER_SECTIONS {
            // Control: the same section is accepted under the standard profile.
            let standard = format!(
                "[daemon]\nbus_id = \"home\"\nsafety_profile = \"standard\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n{vault}{body}",
                vault = if body.contains("[vault]") { "" } else { "[vault]\nenabled = true\n" }
            );
            DaemonConfig::from_toml_str_with_env(&standard, secret_env_lookup)
                .unwrap_or_else(|err| panic!("[{section}] must be valid under standard: {err}"));

            let readonly = format!(
                "[daemon]\nbus_id = \"home\"\nsafety_profile = \"side_by_side_readonly\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n{body}"
            );
            let err = DaemonConfig::from_toml_str_with_env(&readonly, secret_env_lookup)
                .expect_err("a write Adapter must be refused under side_by_side_readonly");
            match err {
                ConfigError::Validation(message) => {
                    assert!(
                        message.contains(&format!("[{section}]")),
                        "error must name [{section}]: {message}"
                    );
                    assert!(
                        message.contains("side_by_side_readonly"),
                        "error must name the profile: {message}"
                    );
                }
                other => panic!("unexpected error for [{section}]: {other}"),
            }
        }
    }

    #[test]
    fn side_by_side_readonly_accepts_passive_sections() {
        let raw = r#"
[daemon]
bus_id = "home"
safety_profile = "side_by_side_readonly"

[ha_bridge]
enabled = true
ws_url = "ws://192.0.2.10:8123/api/websocket"
token = "${WRATH_ROOT_TOKEN}"
owned_prefix = "/adapters/ha-bridge"
read_only = true

[recorder]
enabled = true

[clock]
enabled = true

[sun]
enabled = true

[discovery]
enabled = true

[setup]
enabled = true

[presence]
enabled = true

[energy]
enabled = true

[notify]
enabled = true
default_channel = "alerts"
allowed_cidrs = ["192.168.1.0/24"]

[[notify.channels]]
name = "alerts"
kind = "ntfy"
url = "http://192.168.1.25"
topic = "wrath-alerts"

[diagnostics]
enabled = true

[calendar]
enabled = true
api_base_url = "https://calendar.example.com"
feed_path = "/calendar.ics"
allowed_hosts = ["calendar.example.com"]

[vault]
enabled = true
path = "/var/lib/wrath-unit/vault.bin"
passphrase = "${WRATH_ROOT_TOKEN}"

[unifi]
enabled = true
console_host = "192.168.0.90"
allowed_cidrs = ["192.168.0.0/16"]
secret_handle = "secret://unifi-console"

[ble]
enabled = true

[frigate]
enabled = true

[[frigate.sources]]
name = "unit-frigate"
owned_prefix = "/frigate/unit"
backend = "frigate"
host = "192.168.0.91"
allowed_cidrs = ["192.168.0.0/16"]

[solar]
enabled = true

[[solar.devices]]
name = "unit-solar"
owned_prefix = "/solar/unit"
dialect = "sunspec"
host = "192.168.0.92"
allowed_cidrs = ["192.168.0.0/16"]

[ups]
enabled = true
name = "unit-ups"
owned_prefix = "/ups/unit"
targets = ["192.168.0.93"]
allowed_cidrs = ["192.168.0.0/16"]

[powercalc]
enabled = true
name = "unit-powercalc"
owned_prefix = "/powercalc"

[health]
enabled = true
name = "unit-health"
owned_prefix = "/health"

[room_presence]
enabled = true
name = "unit-room-presence"
owned_prefix = "/room-presence"

[[room_presence.scanners]]
id = "scanner-kitchen"
room = "kitchen"

[[room_presence.devices]]
id = "phone"
address = "AA:BB:CC:DD:EE:01"
"#;
        let config = DaemonConfig::from_toml_str_with_env(raw, secret_env_lookup)
            .expect("passive sections are allowed under side_by_side_readonly");
        assert_eq!(
            config.daemon.safety_profile,
            SafetyProfile::SideBySideReadonly
        );
        assert!(config.ha_bridge.as_ref().is_some_and(|b| b.read_only));
        assert!(config.setup.as_ref().is_some_and(|s| s.enabled));
        assert!(config.unifi.as_ref().is_some_and(|s| s.enabled));
        assert!(config.ble.as_ref().is_some_and(|s| s.enabled));
        assert!(config.frigate.as_ref().is_some_and(|s| s.enabled));
        assert!(config.solar.as_ref().is_some_and(|s| s.enabled));
        assert!(config.ups.as_ref().is_some_and(|s| s.enabled));
        assert!(config.powercalc.as_ref().is_some_and(|s| s.enabled));
        assert!(config.health.as_ref().is_some_and(|s| s.enabled));
        assert!(config.room_presence.as_ref().is_some_and(|s| s.enabled));

        // The same passive set must still be refused when a single write Adapter
        // sneaks in next to it.
        let with_hue = format!(
            "{raw}\n[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"${{WRATH_ROOT_TOKEN}}\"\n"
        );
        let err = DaemonConfig::from_toml_str_with_env(&with_hue, secret_env_lookup)
            .expect_err("one write Adapter is enough to fail closed");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("[hue]")));
    }

    #[test]
    fn setup_allowed_cidrs_must_be_strictly_local() {
        for cidr in ["0.0.0.0/0", "::/0", "8.8.8.0/24"] {
            let raw = format!(
                "[daemon]\nbus_id = \"home\"\n[setup]\nenabled = true\nallowed_cidrs = [\"{cidr}\"]\n"
            );
            let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
                .expect_err("a non-local setup CIDR must fail closed");
            match err {
                ConfigError::Validation(message) => assert!(
                    message.contains("setup.allowed_cidrs"),
                    "unexpected error for {cidr}: {message}"
                ),
                other => panic!("unexpected error for {cidr}: {other}"),
            }
        }

        // Non-local CIDRs are refused even when the section is disabled.
        let raw =
            "[daemon]\nbus_id = \"home\"\n[setup]\nenabled = false\nallowed_cidrs = [\"0.0.0.0/0\"]\n";
        assert!(DaemonConfig::from_toml_str_with_env(raw, |_| None).is_err());

        // An enabled setup Adapter with no egress allow-list must fail closed.
        let raw = "[daemon]\nbus_id = \"home\"\n[setup]\nenabled = true\nallowed_cidrs = []\n";
        let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
            .expect_err("empty setup allow-list must fail closed");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("setup.allowed_cidrs"))
        );

        // Loopback and RFC 1918 remain accepted.
        let raw = "[daemon]\nbus_id = \"home\"\n[setup]\nenabled = true\nallowed_cidrs = [\"127.0.0.1/32\", \"::1/128\", \"192.168.1.0/24\"]\n";
        DaemonConfig::from_toml_str_with_env(raw, |_| None).expect("local CIDRs are accepted");
    }

    #[test]
    fn safety_profile_serializes_as_snake_case() {
        let raw = "[daemon]\nbus_id = \"home\"\nsafety_profile = \"side_by_side_readonly\"\n";
        let config = DaemonConfig::from_toml_str_with_env(raw, |_| None).expect("valid profile");
        let value = serde_json::to_value(config.daemon.safety_profile).expect("serializes");
        assert_eq!(
            value.as_str(),
            Some("side_by_side_readonly"),
            "unexpected serialization: {value:?}"
        );
        assert_eq!(SafetyProfile::default(), SafetyProfile::Standard);
    }

    #[test]
    fn ha_bridge_read_only_defaults_to_true() {
        let raw = minimal_toml("[ha_bridge]\ntoken = \"${WRATH_ROOT_TOKEN}\"\n");
        let config =
            DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup).expect("valid bridge");
        let bridge = config.ha_bridge.expect("bridge section");
        assert!(bridge.read_only, "read_only must fail safe to true");
        assert!(format!("{bridge:?}").contains("read_only: true"));
    }

    #[test]
    fn rejects_plaintext_secrets_in_new_sections() {
        let cases = [
            (
                "[homekit_controller]\nsetup_code = \"482-91-753\"\n",
                "homekit_controller.setup_code",
            ),
            (
                "[esphome]\nencryption_key = \"hunter2hunter2\"\n",
                "esphome.encryption_key",
            ),
            (
                "[presence.webhook_secrets]\nalex = \"literal-hmac\"\n",
                "presence.webhook_secrets.alex",
            ),
            (
                "[presence.webhook_secrets]\nalex = \"secret://presence/alex\"\n",
                "presence.webhook_secrets.alex",
            ),
        ];

        for (raw, expected_field) in cases {
            let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
                .expect_err("plaintext secret must be rejected");
            match err {
                ConfigError::PlaintextSecretInConfig { field } => {
                    assert_eq!(field, expected_field)
                }
                other => panic!("unexpected error for {expected_field}: {other}"),
            }
        }

        // Environment placeholders in the presence secret table are accepted.
        let raw = "[presence.webhook_secrets]\nalex = \"${WRATH_WEBHOOK_SECRET}\"\n";
        let config =
            DaemonConfig::from_toml_str_with_env(raw, secret_env_lookup).expect("placeholder ok");
        assert_eq!(
            config
                .presence
                .expect("presence section")
                .webhook_secrets
                .get("alex")
                .map(String::as_str),
            Some("webhook-hmac-secret")
        );
    }

    #[test]
    fn debug_output_redacts_new_section_secrets() {
        let raw = r#"
[daemon]
bus_id = "home"

[homekit_controller]
enabled = true
target = "192.0.2.31:51827"
setup_code = "${WRATH_HA_CODE}"

[esphome]
enabled = true
host = "192.0.2.41"
encryption_key = "${WRATH_ESP_KEY}"

[presence]
enabled = true
webhook_bind = "127.0.0.1:8799"

[presence.webhook_secrets]
alex = "${WRATH_WEBHOOK_SECRET}"

[backup]
enabled = false
passphrase = "${WRATH_BACKUP_PASSPHRASE}"

[camera]
enabled = false

[[camera.cameras]]
path = "/cameras/unit"
source_id = "unit-cam"
proxy_base = "http://127.0.0.1:8081"
device_service_url = "https://192.168.0.30/onvif/device_service"
username = "unit-camera"
password = "${WRATH_CAMERA_PASSWORD}"
secret_handle = "secret://camera_unit"
"#;
        let config = DaemonConfig::from_toml_str_with_env(raw, secret_env_lookup)
            .expect("valid secret-bearing config");
        let rendered = format!("{config:?}");

        assert!(!rendered.contains("482-91-753"), "{rendered}");
        assert!(!rendered.contains("esphome-encryption-key"), "{rendered}");
        assert!(!rendered.contains("webhook-hmac-secret"), "{rendered}");
        assert!(
            !rendered.contains("unit-test-backup-passphrase"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("unit-test-camera-password"),
            "{rendered}"
        );
        assert!(rendered.contains(REDACTED), "{rendered}");
    }

    #[test]
    fn newer_sections_reject_unsafe_values() {
        // An egress allow-list must name exactly one of hosts / CIDRs, must not
        // use a wildcard, and must keep a plaintext endpoint local.
        for (label, body) in [
            (
                "both allowlists",
                "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
            ),
            (
                "no allowlist",
                "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\n",
            ),
            (
                "wildcard host",
                "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"*\"]\n",
            ),
            (
                "plaintext with public hosts",
                "[media]\nenabled = true\nbase_url = \"http://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\n",
            ),
            (
                "public CIDR",
                "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\nallowed_cidrs = [\"8.8.8.0/24\"]\n",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
                .expect_err("an unsafe egress allow-list must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains("media")),
                "unexpected error for {label}: {err}"
            );
        }

        // A credential must never travel over a plaintext origin.
        for (label, body) in [
            (
                "media",
                "[media]\nenabled = true\nbase_url = \"http://192.168.0.40\"\nsecret_handle = \"secret://media_unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
            ),
            (
                "calendar",
                "[calendar]\nenabled = true\napi_base_url = \"http://192.168.0.41\"\nsecret_handle = \"secret://calendar_unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
            ),
            (
                "shelly",
                "[shelly]\nenabled = true\n\n[[shelly.devices]]\nname = \"unit-relay\"\nfamily = \"switch\"\ndevice_base_url = \"http://192.168.0.20\"\nowned_prefix = \"/shelly/unit-relay\"\nsecret_handle = \"secret://shelly_unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
                .expect_err("a credential over plaintext http must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains("plaintext")),
                "unexpected error for {label}: {err}"
            );
        }

        // A camera proxy origin must be loopback, and a credential needs both halves
        // plus a declared secret:// handle.
        for (label, body) in [
            (
                "non-loopback proxy",
                "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/unit\"\nsource_id = \"unit-cam\"\nproxy_base = \"http://192.168.0.60:8081\"\ndevice_service_url = \"http://192.168.0.30/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
            ),
            (
                "password without username",
                "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/unit\"\nsource_id = \"unit-cam\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"https://192.168.0.30/onvif/device_service\"\npassword = \"${WRATH_CAMERA_PASSWORD}\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
            ),
            (
                "credential without declared handle",
                "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/unit\"\nsource_id = \"unit-cam\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"https://192.168.0.30/onvif/device_service\"\nusername = \"unit-camera\"\npassword = \"${WRATH_CAMERA_PASSWORD}\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
            ),
            (
                "credential over plaintext device URL",
                "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/unit\"\nsource_id = \"unit-cam\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.30/onvif/device_service\"\nusername = \"unit-camera\"\npassword = \"${WRATH_CAMERA_PASSWORD}\"\nsecret_handle = \"secret://camera_unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
                .expect_err("an unsafe camera declaration must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains("camera")),
                "unexpected error for {label}: {err}"
            );
        }

        // Speech endpoints stay strictly local, and a room slug keeps its charset.
        for (label, body) in [
            (
                "public speech host",
                "[voice]\nenabled = true\n\n[[voice.satellites]]\npath = \"/voice/satellites/unit\"\nroom = \"unit\"\nwake_word = \"wrath\"\n\n[voice.stt]\nendpoint = \"https://speech.example.com/v1/transcribe\"\nallowed_hosts = [\"speech.example.com\"]\n\n[voice.intent]\n\n[[voice.intent.targets]]\npath = \"/rooms/unit/lamp\"\nkind = \"switch\"\naliases = [\"unit lamp\"]\nrequest_schema = \"switch@1\"\nsafety = \"standard\"\n\n[voice.tts]\nendpoint = \"http://127.0.0.1:9001/v1/synthesize\"\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
            ),
            (
                "bad room slug",
                "[voice]\nenabled = true\n\n[[voice.satellites]]\npath = \"/voice/satellites/unit\"\nroom = \"Unit Room\"\nwake_word = \"wrath\"\n\n[voice.stt]\nendpoint = \"http://127.0.0.1:9000/v1/transcribe\"\nallowed_cidrs = [\"127.0.0.1/32\"]\n\n[voice.intent]\n\n[[voice.intent.targets]]\npath = \"/rooms/unit/lamp\"\nkind = \"switch\"\naliases = [\"unit lamp\"]\nrequest_schema = \"switch@1\"\nsafety = \"standard\"\n\n[voice.tts]\nendpoint = \"http://127.0.0.1:9001/v1/synthesize\"\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
                .expect_err("an unsafe voice declaration must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains("voice")),
                "unexpected error for {label}: {err}"
            );
        }

        // An Adapter name may never take over a built-in principal.
        for name in [
            "setup",
            "vault",
            "config",
            "http-daemon",
            "insteon-plm",
            "wrath-adapter-camera",
            "wrath-adapter-homekit-controller",
        ] {
            let body = format!(
                "[media]\nenabled = true\nname = \"{name}\"\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\n"
            );
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(&body), secret_env_lookup)
                .expect_err("a reserved Adapter name must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains("built-in")),
                "unexpected error for {name}: {err}"
            );
        }

        // A relative path segment is never a valid Adapter name.
        for name in [".", ".."] {
            let body = format!(
                "[media]\nenabled = true\nname = \"{name}\"\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\n"
            );
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(&body), secret_env_lookup)
                .expect_err("a relative path segment must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains("relative path segment")),
                "unexpected error for {name}: {err}"
            );
        }

        // A secret:// handle needs a Vault to resolve it.
        let raw = minimal_toml(
            "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\nsecret_handle = \"secret://media_unit\"\nallowed_hosts = [\"media.example.com\"]\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
            .expect_err("a secret handle without a Vault must be refused");
        assert!(matches!(&err, ConfigError::Validation(message) if message.contains("vault")));

        // Bounded values stay bounded.
        for (label, body) in [
            (
                "media period",
                "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\nsnapshot_period_secs = 100000\n",
            ),
            (
                "diagnostics cadence",
                "[diagnostics]\nenabled = true\nevaluate_interval_ms = 1\n",
            ),
            (
                "diagnostics window",
                "[diagnostics]\nenabled = true\nstale_after_ms = 600000\noffline_after_ms = 60000\n",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
                .expect_err("an out-of-range value must be refused");
            assert!(
                matches!(err, ConfigError::Validation(_)),
                "unexpected error for {label}: {err}"
            );
        }

        // Two cameras without names, two cameras with one name, a colliding Adapter name, a
        // reserved owned prefix, an empty secret handle and a non-loopback stream bridge all
        // fail closed.
        for (label, body, fragment) in [
            (
                "two cameras without names",
                "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/one\"\nsource_id = \"one\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.30/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[camera.cameras]]\npath = \"/cameras/two\"\nsource_id = \"two\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.31/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "camera.cameras[1].name",
            ),
            (
                "two cameras with one name",
                "[camera]\nenabled = true\n\n[[camera.cameras]]\nname = \"camera-one\"\npath = \"/cameras/one\"\nsource_id = \"one\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.30/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n\n[[camera.cameras]]\nname = \"camera-one\"\npath = \"/cameras/two\"\nsource_id = \"two\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.31/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "duplicates another Adapter name",
            ),
            (
                "a named camera taking the unnamed camera's name",
                "[camera]\nenabled = true\n\n[[camera.cameras]]\nname = \"wrath-adapter-camera\"\npath = \"/cameras/one\"\nsource_id = \"one\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.30/onvif/device_service\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "built-in Adapter",
            ),
            (
                "colliding adapter names",
                "[media]\nenabled = true\nname = \"unit-media\"\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\n\n[calendar]\nenabled = true\nname = \"unit-media\"\napi_base_url = \"https://calendar.example.com\"\nallowed_hosts = [\"calendar.example.com\"]\n",
                "duplicates another Adapter name",
            ),
            (
                "reserved owned prefix",
                "[media]\nenabled = true\nowned_prefix = \"/adapters/media\"\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\n",
                "must not lie under /adapters",
            ),
            (
                "non-loopback stream bridge",
                "[camera]\nenabled = true\n\n[[camera.cameras]]\npath = \"/cameras/unit\"\nsource_id = \"unit-cam\"\nproxy_base = \"http://127.0.0.1:8081\"\ndevice_service_url = \"http://192.168.0.30/onvif/device_service\"\nstream_bridge_url = \"http://192.168.0.70:8554\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "loopback",
            ),
            (
                "invalid adapter name",
                "[media]\nenabled = true\nname = \"unit media\"\nbase_url = \"https://media.example.com\"\nallowed_hosts = [\"media.example.com\"]\n",
                "media.name",
            ),
            (
                "invalid wrath path",
                "[diagnostics]\nenabled = true\nowned_prefix = \"/adapters/diag nostics\"\n",
                "not a valid Path",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
                .expect_err("an unsafe declaration must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains(fragment)),
                "unexpected error for {label}: {err}"
            );
        }

        // A slash-bearing handle is not a Vault secret name and must be refused
        // before an Adapter tries to resolve it.
        for (label, body) in [
            (
                "media",
                "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\nsecret_handle = \"secret://adapters/media/unit\"\nallowed_hosts = [\"media.example.com\"]\n",
            ),
            (
                "calendar",
                "[calendar]\nenabled = true\napi_base_url = \"https://calendar.example.com\"\nsecret_handle = \"secret://adapters/calendar/unit\"\nallowed_hosts = [\"calendar.example.com\"]\n",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
                .expect_err("a path-shaped secret handle must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains("flat Vault secret name")),
                "unexpected error for {label}: {err}"
            );
        }

        // A malformed endpoint and a malformed glob are refused while validating.
        for (label, body, fragment) in [
            (
                "malformed url",
                "[media]\nenabled = true\nbase_url = \"http://media.example.com:99999\"\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
                "not a valid URL",
            ),
            (
                "malformed glob",
                "[calendar]\nenabled = true\napi_base_url = \"https://calendar.example.com\"\nallowed_hosts = [\"calendar.example.com\"]\nclock_glob = \"adapters/clock/**\"\n",
                "not a valid glob",
            ),
            (
                "two satellites",
                "[voice]\nenabled = true\n\n[[voice.satellites]]\npath = \"/voice/satellites/one\"\nroom = \"one\"\nwake_word = \"wrath\"\n\n[[voice.satellites]]\npath = \"/voice/satellites/two\"\nroom = \"two\"\nwake_word = \"wrath\"\n\n[voice.stt]\nendpoint = \"http://127.0.0.1:9000/v1/transcribe\"\nallowed_cidrs = [\"127.0.0.1/32\"]\n\n[voice.intent]\n\n[[voice.intent.targets]]\npath = \"/rooms/one/lamp\"\nkind = \"switch\"\naliases = [\"one lamp\"]\nrequest_schema = \"switch@1\"\nsafety = \"standard\"\n\n[voice.tts]\nendpoint = \"http://127.0.0.1:9001/v1/synthesize\"\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
                "exactly one satellite",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), secret_env_lookup)
                .expect_err("a malformed endpoint, glob or satellite set must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains(fragment)),
                "unexpected error for {label}: {err}"
            );
        }

        // A whitespace-only handle is treated as unset everywhere, so it neither
        // reaches an Adapter nor demands a Vault.
        DaemonConfig::from_toml_str_with_env(
            &minimal_toml(
                "[media]\nenabled = true\nbase_url = \"https://media.example.com\"\nsecret_handle = \"   \"\nallowed_hosts = [\"media.example.com\"]\n",
            ),
            secret_env_lookup,
        )
        .expect("a whitespace-only secret handle is treated as unset");

        // The backup Adapter must be able to archive what the daemon actually stores.
        for (label, body, fragment) in [
            (
                "relative data_dir",
                "[daemon]\ndata_dir = \"wrath-data\"\nstate_db = \"wrath-data/state.db\"\n\n[vault]\nenabled = true\npath = \"wrath-data/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
                "daemon.data_dir",
            ),
            (
                "state_db elsewhere",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/other.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
                "daemon.state_db",
            ),
            (
                "config root elsewhere",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[config]\nenabled = true\nroot = \"/etc/wrath-unit\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
                "config.root",
            ),
            (
                "restore root inside the data dir",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\nrestore_roots = [\"/var/lib/wrath-unit/restores\"]\n",
                "restore_roots",
            ),
            (
                "vault disabled",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
                "vault",
            ),
            (
                "vault elsewhere",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/sealed.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
                "vault.path",
            ),
            (
                "recorder elsewhere",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[recorder]\nenabled = true\ndb_path = \"/var/lib/wrath-unit/history.db\"\n\n[backup]\nenabled = true\ninclude_recorder = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
                "recorder.db_path",
            ),
            (
                "homekit pairings elsewhere",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[homekit]\nenabled = true\nbridge_name = \"unit\"\nhost_name = \"unit\"\nsetup_code = \"${WRATH_HA_CODE}\"\npairing_store_path = \"/var/lib/wrath-unit/pairings.json\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
                "homekit.pairing_store_path",
            ),
            (
                "archive dir inside the config tree",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[backup]\nenabled = true\narchive_dir = \"/var/lib/wrath-unit/config/backups\"\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
                "archive_dir",
            ),
            (
                "weak passphrase",
                "[daemon]\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n\n[backup]\nenabled = true\nkey_id = \"unit-backup\"\npassphrase = \"${WRATH_WEAK_PASSPHRASE}\"\n",
                "backup.passphrase",
            ),
        ] {
            let raw = if body.starts_with("[daemon]") {
                body.replacen("[daemon]", "[daemon]\nbus_id = \"home\"", 1)
            } else {
                minimal_toml(body)
            };
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("an unarchivable layout must be refused");
            assert!(
                matches!(&err, ConfigError::Validation(message) if message.contains(fragment)),
                "unexpected error for {label}: {err}"
            );
        }
    }

    #[test]
    fn setup_section_parses_and_validates() {
        let raw = minimal_toml(
            "[setup]\nenabled = true\nowned_prefix = \"/adapters/setup\"\nmax_active_flows = 8\nmax_discovered_candidates = 16\n",
        );
        let config = DaemonConfig::from_toml_str_with_env(&raw, |_| None).expect("valid setup");
        let setup = config.setup.expect("setup section");
        assert!(setup.enabled);
        assert_eq!(setup.max_active_flows, 8);

        let raw = minimal_toml("[setup]\nenabled = true\nmax_active_flows = 0\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("zero flow cap must be rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("max_active_flows"))
        );

        let raw = minimal_toml("[setup]\nenabled = true\nmax_discovered_candidates = 0\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("zero candidate cap must be rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("max_discovered_candidates"))
        );

        let raw = minimal_toml("[setup]\nenabled = true\nowned_prefix = \"adapters/setup\"\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("relative prefix must be rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("owned_prefix"))
        );
    }

    #[test]
    fn an_apple_home_bridge_offers_the_homes_devices_by_default() {
        let config = DaemonConfig::from_toml_str(
            "[daemon]\ndata_dir = \"/tmp/x\"\nstate_db = \"/tmp/x/state.db\"\n[homekit]\nenabled = true\n",
        )
        .expect("a bare [homekit] section is valid");
        let bridge = config.homekit.expect("section");
        assert_eq!(bridge.bind_addr.to_string(), "[::]:51826");
        let scope = wrath_core::PathGlob::new(&bridge.scope).expect("glob");
        for device in ["/hue/lights/1", "/home/kitchen/pendants", "/zigbee/hall_sensor", "/aladdin/garage/main"] {
            assert!(scope.matches(&wrath_core::Path::new(device).unwrap()), "{device}");
        }
    }

    #[test]
    fn homekit_exclusions_accept_paths_and_reject_invalid_or_excess_entries() {
        let parse = |setting: &str| {
            let raw = minimal_toml(&format!("[homekit]\n{setting}\n"));
            DaemonConfig::from_toml_str_with_env(&raw, |_| None)
        };
        assert!(parse("").unwrap().homekit.unwrap().exclude.is_empty());
        let config = parse(r#"exclude = ["/home/hue/**", "/home/insteon/hall-switch"]"#).unwrap();
        assert_eq!(config.homekit.unwrap().exclude, ["/home/hue/**", "/home/insteon/hall-switch"]);
        for bad in ["", "   ", "home/hue", "/home/**/lamp", "/home//lamp"] {
            let err = parse(&format!(r#"exclude = ["/home/plug", "{bad}"]"#)).unwrap_err();
            assert!(err.to_string().contains("homekit.exclude[1]"), "{err}");
        }
        let entries = vec![r#""/home/plug""#; 129].join(",");
        let err = parse(&format!("exclude = [{entries}]")).unwrap_err();
        assert!(err.to_string().contains("128"), "{err}");
    }

    #[test]
    fn homekit_groups_are_opt_in() {
        for (setting, expected) in [("", false), ("include_groups = true", true)] {
            let raw = minimal_toml(&format!("[homekit]\n{setting}\n"));
            let config = DaemonConfig::from_toml_str_with_env(&raw, |_| None).unwrap();
            assert_eq!(config.homekit.unwrap().include_groups, expected);
        }
    }

    #[test]
    fn homekit_controller_section_parses_and_validates() {
        let raw = minimal_toml(
            "[homekit_controller]\nenabled = true\ntarget = \"192.0.2.31:51827\"\nsetup_code = \"${WRATH_HA_CODE}\"\n",
        );
        let config = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
            .expect("valid controller");
        let controller = config.homekit_controller.expect("controller section");
        assert_eq!(controller.target, "192.0.2.31:51827".parse().ok());
        assert_eq!(controller.owned_prefix, "/homekit");
        assert_eq!(controller.accessory_label, "homekit-accessory");

        let raw = minimal_toml("[homekit_controller]\nenabled = true\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("missing target must be rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("homekit_controller.target"))
        );

        let raw = minimal_toml(
            "[homekit_controller]\nenabled = true\ntarget = \"192.0.2.31:51827\"\nsetup_code = \"${WRATH_BAD_CODE}\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw, |name| {
            (name == "WRATH_BAD_CODE").then(|| "031-45-154".to_string())
        })
        .expect_err("well-known setup code must be rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("setup_code")));
    }

    #[test]
    fn esphome_section_parses_and_validates() {
        let raw = minimal_toml(
            "[esphome]\nenabled = true\nhost = \"192.0.2.41\"\nencryption_key = \"${WRATH_ESP_KEY}\"\nexpected_node_name = \"wrath-esphome\"\n",
        );
        let config =
            DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup).expect("valid esphome");
        let esphome = config.esphome.expect("esphome section");
        assert_eq!(esphome.port, 6053);
        assert_eq!(esphome.max_entities, 512);
        assert_eq!(esphome.owned_prefix, "/esphome");

        let raw = minimal_toml("[esphome]\nenabled = true\nhost = \"192.0.2.41\"\nport = 0\n");
        let err =
            DaemonConfig::from_toml_str_with_env(&raw, |_| None).expect_err("port 0 rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("port")));

        let raw =
            minimal_toml("[esphome]\nenabled = true\nhost = \"192.0.2.41\"\nmax_entities = 0\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("zero entity cap rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("max_entities"))
        );
    }

    #[test]
    fn zwave_and_matter_sections_parse_and_validate() {
        let raw = minimal_toml(
            "[zwave]\nenabled = true\nserver_url = \"ws://192.0.2.50:3000\"\n\n[matter]\nenabled = true\nws_url = \"ws://192.0.2.51:5580/ws\"\n",
        );
        let config = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect("valid zwave + matter config");
        assert_eq!(config.zwave.expect("zwave section").owned_prefix, "/zwave");
        assert_eq!(
            config.matter.expect("matter section").owned_prefix,
            "/matter"
        );

        let raw = minimal_toml("[zwave]\nenabled = true\nserver_url = \"\"\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("empty zwave url rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("server_url")));

        let raw = minimal_toml("[matter]\nenabled = true\nws_url = \"   \"\n");
        let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect_err("empty matter url rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("ws_url")));
    }

    #[test]
    fn notify_section_parses_and_validates() {
        let valid = minimal_toml(
            r#"
[vault]
enabled = true

[notify]
enabled = true
owned_prefix = "/notify"
default_channel = "alerts"
allowed_hosts = ["192.0.2.20"]

[[notify.channels]]
name = "alerts"
kind = "ntfy"
url = "https://192.0.2.20"
topic = "wrath-alerts"

[[notify.channels]]
name = "pager"
kind = "pushover"
secret_handle = "secret://notify/pushover-app"
user_secret_handle = "secret://notify/pushover-user"
"#,
        );
        let config =
            DaemonConfig::from_toml_str_with_env(&valid, |_| None).expect("valid notify config");
        let notify = config.notify.expect("notify section");
        assert_eq!(notify.channels.len(), 2);
        assert_eq!(notify.default_channel, "alerts");

        let duplicate = minimal_toml(
            "[notify]\nenabled = true\ndefault_channel = \"a\"\n\n[[notify.channels]]\nname = \"a\"\nkind = \"ntfy\"\nurl = \"https://192.0.2.20\"\ntopic = \"t\"\n\n[[notify.channels]]\nname = \"a\"\nkind = \"ntfy\"\nurl = \"https://192.0.2.20\"\ntopic = \"t\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&duplicate, |_| None)
            .expect_err("duplicate channel names rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("duplicate notify channel"))
        );

        let missing_default = minimal_toml(
            "[notify]\nenabled = true\ndefault_channel = \"ghost\"\n\n[[notify.channels]]\nname = \"a\"\nkind = \"mock\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&missing_default, |_| None)
            .expect_err("unknown default channel rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("default_channel"))
        );

        let both_allowlists = minimal_toml(
            "[notify]\nenabled = true\ndefault_channel = \"a\"\nallowed_cidrs = [\"192.0.2.0/24\"]\nallowed_hosts = [\"192.0.2.20\"]\n\n[[notify.channels]]\nname = \"a\"\nkind = \"mock\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&both_allowlists, |_| None)
            .expect_err("cidr + host allow-lists are mutually exclusive");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("not both")));

        let raw_secret = minimal_toml(
            "[notify]\nenabled = true\ndefault_channel = \"hook\"\n\n[[notify.channels]]\nname = \"hook\"\nkind = \"webhook\"\nurl = \"https://192.0.2.20/hook\"\nsecret_handle = \"raw-token\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw_secret, |_| None)
            .expect_err("raw channel secret rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("secret://")));

        let ntfy_no_topic = minimal_toml(
            "[notify]\nenabled = true\ndefault_channel = \"a\"\n\n[[notify.channels]]\nname = \"a\"\nkind = \"ntfy\"\nurl = \"https://192.0.2.20\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&ntfy_no_topic, |_| None)
            .expect_err("ntfy needs a topic");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("topic")));

        let webhook_no_secret = minimal_toml(
            "[notify]\nenabled = true\ndefault_channel = \"a\"\n\n[[notify.channels]]\nname = \"a\"\nkind = \"webhook\"\nurl = \"https://192.0.2.20/hook\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&webhook_no_secret, |_| None)
            .expect_err("webhook needs a secret handle");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("secret_handle"))
        );

        let pushover_no_user = minimal_toml(
            "[notify]\nenabled = true\ndefault_channel = \"a\"\n\n[[notify.channels]]\nname = \"a\"\nkind = \"pushover\"\nsecret_handle = \"secret://notify/app\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&pushover_no_user, |_| None)
            .expect_err("pushover needs a user secret handle");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("user_secret_handle"))
        );
    }

    #[test]
    fn presence_section_parses_and_validates() {
        let valid = minimal_toml(
            r#"
[presence]
enabled = true
owned_prefix = "/presence"
people = ["alex"]
webhook_bind = "127.0.0.1:8799"

[presence.webhook_secrets]
alex = "${WRATH_WEBHOOK_SECRET}"

[[presence.zones]]
name = "home"
lat = 51.4779
lon = -0.0015
radius_m = 150.0
"#,
        );
        let config = DaemonConfig::from_toml_str_with_env(&valid, secret_env_lookup)
            .expect("valid presence config");
        let presence = config.presence.expect("presence section");
        assert_eq!(presence.zones.len(), 1);
        assert_eq!(presence.clock_glob.as_deref(), Some("/adapters/clock/**"));

        let zero_radius = minimal_toml(
            "[presence]\nenabled = true\n\n[[presence.zones]]\nname = \"home\"\nlat = 0.0\nlon = 0.0\nradius_m = 0.0\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&zero_radius, |_| None)
            .expect_err("zero radius rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("radius_m")));

        let bad_lat = minimal_toml(
            "[presence]\nenabled = true\n\n[[presence.zones]]\nname = \"home\"\nlat = 91.0\nlon = 0.0\nradius_m = 10.0\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&bad_lat, |_| None)
            .expect_err("out-of-range latitude rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("lat")));

        let bind_without_secrets =
            minimal_toml("[presence]\nenabled = true\nwebhook_bind = \"127.0.0.1:8799\"\n");
        let err = DaemonConfig::from_toml_str_with_env(&bind_without_secrets, |_| None)
            .expect_err("webhook bind needs per-person secrets");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("webhook_secrets"))
        );
    }

    #[test]
    fn energy_days_follow_the_home_time_zone_unless_an_offset_is_set() {
        let config = DaemonConfig::from_toml_str_with_env(
            &minimal_toml("time_zone = \"Asia/Kolkata\"\n\n[energy]\nenabled = true\n"),
            |_| None,
        )
        .expect("valid");
        let home = config.daemon.home_zone().expect("a zone");
        let energy = config.energy.expect("energy");
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-05T12:00:00Z").unwrap().to_utc();
        assert_eq!(energy.owned_prefix, "/energy");
        assert_eq!(energy.day_offset_minutes(&home, now), 330);
        let set = EnergySection { utc_offset_minutes: Some(60), ..energy };
        assert_eq!(set.day_offset_minutes(&home, now), 60);

        let unknown = DaemonConfig::from_toml_str_with_env(&minimal_toml("time_zone = \"Mars/Base\"\n"), |_| None)
            .and_then(|config| config.validate());
        let message = format!("{}", unknown.expect_err("refused"));
        assert!(message.contains("daemon.time_zone") && message.contains("Mars/Base"), "{message}");
    }

    #[test]
    fn energy_section_parses_and_validates() {
        let valid = minimal_toml(
            r#"
[energy]
enabled = true
owned_prefix = "/adapters/energy"
price_source = "/prices/day-ahead"
subscribe_glob = "/meters/**"
currency = "EUR"
utc_offset_minutes = 60
default_import_rate = 0.30
default_export_rate = 0.08

[[energy.bindings]]
glob = "/meters/solar/**"
role = "solar"

[[energy.bindings]]
glob = "/meters/grid/**"
role = "grid_net"
"#,
        );
        let config =
            DaemonConfig::from_toml_str_with_env(&valid, |_| None).expect("valid energy config");
        let energy = config.energy.expect("energy section");
        assert_eq!(energy.owned_prefix, "/adapters/energy");
        assert_eq!(energy.bindings.len(), 2);
        assert_eq!(energy.price_source.as_deref(), Some("/prices/day-ahead"));
        let glob = valid.replace("/prices/day-ahead", "/prices/**");
        assert!(DaemonConfig::from_toml_str_with_env(&glob, |_| None).is_err());
        assert_eq!(energy.currency, "EUR");
        assert!(energy.emit_on_update);

        let bad_offset = minimal_toml("[energy]\nenabled = true\nutc_offset_minutes = 900\n");
        let err = DaemonConfig::from_toml_str_with_env(&bad_offset, |_| None)
            .expect_err("offset out of range rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("utc_offset_minutes"))
        );

        let negative_rate = minimal_toml("[energy]\nenabled = true\ndefault_import_rate = -0.1\n");
        let err = DaemonConfig::from_toml_str_with_env(&negative_rate, |_| None)
            .expect_err("negative rate rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("default_import_rate"))
        );

        let nan_rate = minimal_toml("[energy]\nenabled = true\ndefault_export_rate = nan\n");
        let err = DaemonConfig::from_toml_str_with_env(&nan_rate, |_| None)
            .expect_err("non-finite rate rejected");
        assert!(
            matches!(err, ConfigError::Validation(message) if message.contains("default_export_rate"))
        );

        let bad_role = minimal_toml(
            "[energy]\nenabled = true\n\n[[energy.bindings]]\nglob = \"/meters/kettle/**\"\nrole = \"kettle\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&bad_role, |_| None)
            .expect_err("unknown energy role rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("role")));
    }

    #[test]
    fn rejects_raw_secret_handles_in_disabled_notify_channels() {
        for (field, secret_field) in [
            ("secret_handle", "secret_handle"),
            ("user_secret_handle", "user_secret_handle"),
        ] {
            let raw = format!(
                "[daemon]\nbus_id = \"home\"\n[notify]\nenabled = false\ndefault_channel = \"hook\"\n\n[[notify.channels]]\nname = \"hook\"\nkind = \"webhook\"\nurl = \"https://192.0.2.20/hook\"\n{field} = \"raw-token\"\n"
            );
            let err = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
                .expect_err("a raw secret handle must be rejected even when notify is disabled");
            match err {
                ConfigError::Validation(message) => assert!(
                    message.contains("secret://"),
                    "unexpected error for {secret_field}: {message}"
                ),
                other => panic!("unexpected error for {secret_field}: {other}"),
            }
        }

        // A secret:// reference in a disabled section stays valid.
        let raw = "[daemon]\nbus_id = \"home\"\n[notify]\nenabled = false\n\n[[notify.channels]]\nname = \"hook\"\nkind = \"webhook\"\nurl = \"https://192.0.2.20/hook\"\nsecret_handle = \"secret://notify/hook\"\n";
        DaemonConfig::from_toml_str_with_env(raw, |_| None)
            .expect("a Vault reference is accepted while disabled");
    }

    #[test]
    fn rejects_credentials_smuggled_into_urls() {
        let cases = [
            (
                "[daemon]\nbus_id = \"home\"\n[zwave]\nserver_url = \"ws://user:pass@192.0.2.50:3000\"\n",
                "zwave.server_url",
            ),
            (
                "[daemon]\nbus_id = \"home\"\n[matter]\nws_url = \"ws://192.0.2.51:5580/ws?token=abc\"\n",
                "matter.ws_url",
            ),
            (
                "[daemon]\nbus_id = \"home\"\n[notify]\nenabled = false\n\n[[notify.channels]]\nname = \"hook\"\nkind = \"webhook\"\nurl = \"https://api-key@192.0.2.20/hook\"\n",
                "notify.channels[].url",
            ),
            (
                "[daemon]\nbus_id = \"home\"\n[notify]\nenabled = false\n\n[[notify.channels]]\nname = \"hook\"\nkind = \"webhook\"\nurl = \"https://192.0.2.20/hook?key=abc\"\n",
                "notify.channels[].url",
            ),
        ];

        for (raw, field) in cases {
            let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
                .expect_err("userinfo/query strings must be rejected in endpoint URLs");
            match err {
                ConfigError::Validation(message) => {
                    assert!(
                        message.contains(field),
                        "error must name {field}: {message}"
                    );
                }
                other => panic!("unexpected error for {field}: {other}"),
            }
        }

        // Plain URLs (path only, no userinfo, no query) keep working.
        let raw = "[daemon]\nbus_id = \"home\"\n[zwave]\nenabled = true\nserver_url = \"ws://192.0.2.50:3000/ws\"\n";
        DaemonConfig::from_toml_str_with_env(raw, |_| None).expect("plain URL is accepted");
    }

    #[test]
    fn http_section_parses_and_validates() {
        let raw = minimal_toml(
            r#"[vault]
enabled = true
path = "wrath-data/vault.db"
passphrase = "${WRATH_VAULT_PASSPHRASE}"

[http]
enabled = true
name = "http-unit"
owned_prefix = "/adapters/http-unit"
clock_glob = "/adapters/clock/**"
max_webhook_body_bytes = 4096
allowed_cidrs = ["127.0.0.1/32"]

[[http.webhooks]]
route_id = "doorbell"
thing_path = "/adapters/http-unit/doorbell"
secret = "${WRATH_HTTP_WEBHOOK_SECRET}"
secret_handle = "secret://http/doorbell"
replay_window_secs = 300
mapping = { schema = "doorbell.ring@1", fields = { event = "event" } }

[[http.poll_targets]]
name = "weather"
url = "https://192.0.2.60/weather.json"
thing_path = "/adapters/http-unit/weather"
every_n_ticks = 5
mapping = { schema = "weather.reading@1", fields = { temperature = "current.temp_c" }, optional_fields = ["temperature"] }
"#,
        );
        let config = DaemonConfig::from_toml_str_with_env(&raw, |name| match name {
            "WRATH_HTTP_WEBHOOK_SECRET" => Some("unit-http-webhook-secret".to_string()),
            "WRATH_VAULT_PASSPHRASE" => Some("unit-vault-passphrase".to_string()),
            _ => None,
        })
        .expect("valid http section");

        let http = config.http.as_ref().expect("http section");
        assert!(http.enabled);
        assert_eq!(http.name, "http-unit");
        assert_eq!(http.webhooks.len(), 1);
        assert_eq!(http.webhooks[0].route_id, "doorbell");
        assert_eq!(
            http.webhooks[0].secret.as_deref(),
            Some("unit-http-webhook-secret")
        );
        assert_eq!(http.poll_targets.len(), 1);
        assert_eq!(http.poll_targets[0].every_n_ticks, 5);
        assert_eq!(
            http.poll_targets[0].mapping.optional_fields,
            vec!["temperature".to_string()]
        );

        // A redacting Debug never reveals the expanded HMAC secret.
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("unit-http-webhook-secret"), "{rendered}");
        assert!(rendered.contains(REDACTED), "{rendered}");
    }

    #[test]
    fn http_section_rejects_unsafe_configurations() {
        for (body, expected) in [
            // An unauthenticated webhook would let any local process inject
            // ExternalUntrusted Events onto the bus.
            (
                "[http]\nenabled = true\nname = \"http-unit\"\n\n[[http.webhooks]]\nroute_id = \"a\"\nthing_path = \"/adapters/http-unit/a\"\nmapping = { schema = \"x@1\" }\n",
                "http.webhooks[0].secret is required",
            ),
            // Nothing to do.
            (
                "[http]\nenabled = true\nname = \"http-unit\"\n",
                "at least one webhook or poll target",
            ),
            // A literal HMAC secret in the file is unrecoverable from history.
            (
                "[http]\nenabled = true\nname = \"http-unit\"\n\n[[http.webhooks]]\nroute_id = \"a\"\nthing_path = \"/adapters/http-unit/a\"\nsecret = \"literal\"\nmapping = { schema = \"x@1\" }\n",
                "http.webhooks[0].secret",
            ),
            // Duplicate routes would shadow each other.
            (
                "[http]\nenabled = true\nname = \"http-unit\"\n\n[[http.webhooks]]\nroute_id = \"a\"\nthing_path = \"/adapters/http-unit/a\"\nsecret = \"${S}\"\nmapping = { schema = \"x@1\" }\n\n[[http.webhooks]]\nroute_id = \"a\"\nthing_path = \"/adapters/http-unit/b\"\nsecret = \"${S}\"\nmapping = { schema = \"x@1\" }\n",
                "duplicates another webhook route",
            ),
            // A poll target must be a real http(s) URL with no embedded credentials.
            (
                "[http]\nenabled = true\nname = \"http-unit\"\n\n[[http.poll_targets]]\nname = \"t\"\nurl = \"ftp://192.0.2.60/x\"\nthing_path = \"/adapters/http-unit/t\"\nmapping = { schema = \"x@1\" }\n",
                "http.poll_targets[0].url",
            ),
            // An unversioned schema name cannot be registered.
            (
                "[http]\nenabled = true\nname = \"http-unit\"\n\n[[http.poll_targets]]\nname = \"t\"\nurl = \"https://192.0.2.60/x\"\nthing_path = \"/adapters/http-unit/t\"\nmapping = { schema = \"unversioned\" }\n",
                "http.poll_targets[0].mapping.schema",
            ),
            // A public egress CIDR would let the poller reach the internet.
            (
                "[http]\nenabled = true\nname = \"http-unit\"\nallowed_cidrs = [\"8.8.8.0/24\"]\n\n[[http.poll_targets]]\nname = \"t\"\nurl = \"https://192.0.2.60/x\"\nthing_path = \"/adapters/http-unit/t\"\nmapping = { schema = \"x@1\" }\n",
                "http.allowed_cidrs",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), |name| {
                (name == "S").then(|| "expanded".to_string())
            })
            .expect_err("an unsafe http configuration must be refused");
            let message = err.to_string();
            assert!(
                message.contains(expected) || message.contains(&field_label(expected)),
                "error must mention {expected}: {message}"
            );
        }
    }

    #[test]
    fn http_section_is_passive_under_side_by_side_readonly() {
        // The HTTP Adapter only receives webhooks and polls JSON; every Event it
        // produces is `ExternalUntrusted`, so it never actuates the house itself.
        let raw = "[daemon]\nbus_id = \"home\"\nsafety_profile = \"side_by_side_readonly\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n[http]\nenabled = true\nname = \"http-unit\"\n\n[[http.poll_targets]]\nname = \"t\"\nurl = \"https://192.0.2.60/x\"\nthing_path = \"/adapters/http-unit/t\"\nmapping = { schema = \"x@1\" }\n";
        let config = DaemonConfig::from_toml_str_with_env(raw, |_| None)
            .expect("the http Adapter is passive under side_by_side_readonly");
        assert_eq!(
            config.daemon.safety_profile,
            SafetyProfile::SideBySideReadonly
        );
        assert!(config.http.as_ref().expect("http section").enabled);
    }

    #[test]
    fn multiple_homekit_controllers_parse_and_must_not_collide() {
        let raw = minimal_toml(
            r#"[homekit_controller]
enabled = true
target = "192.0.2.31:51827"
pairing_store_path = "wrath-data/one.json"
owned_prefix = "/homekit/one"

[[homekit_controllers]]
enabled = true
target = "192.0.2.32:51827"
pairing_store_path = "wrath-data/two.json"
owned_prefix = "/homekit/two"

[[homekit_controllers]]
enabled = false
target = "192.0.2.33:51827"
pairing_store_path = "wrath-data/three.json"
owned_prefix = "/homekit/three"
"#,
        );
        let config = DaemonConfig::from_toml_str_with_env(&raw, |_| None)
            .expect("multi-accessory homekit_controller config");
        assert_eq!(config.all_homekit_controllers().len(), 3);
        assert_eq!(
            config
                .all_homekit_controllers()
                .iter()
                .filter(|section| section.enabled)
                .count(),
            2
        );

        // Two Controller instances must never share a pairing store or an owned
        // prefix: they would fight over one Ed25519 identity and mount Paths twice.
        for (body, expected) in [
            (
                "[homekit_controller]\nenabled = true\ntarget = \"192.0.2.31:51827\"\npairing_store_path = \"wrath-data/same.json\"\nowned_prefix = \"/homekit/a\"\n\n[[homekit_controllers]]\nenabled = true\ntarget = \"192.0.2.32:51827\"\npairing_store_path = \"wrath-data/same.json\"\nowned_prefix = \"/homekit/b\"\n",
                "pairing_store_path",
            ),
            (
                "[homekit_controller]\nenabled = true\ntarget = \"192.0.2.31:51827\"\npairing_store_path = \"wrath-data/a.json\"\nowned_prefix = \"/homekit/same\"\n\n[[homekit_controllers]]\nenabled = true\ntarget = \"192.0.2.32:51827\"\npairing_store_path = \"wrath-data/b.json\"\nowned_prefix = \"/homekit/same\"\n",
                "owned_prefix",
            ),
            (
                "[[homekit_controllers]]\nenabled = true\npairing_store_path = \"wrath-data/a.json\"\n",
                "homekit_controllers[0].target",
            ),
        ] {
            let err = DaemonConfig::from_toml_str_with_env(&minimal_toml(body), |_| None)
                .expect_err("colliding or incomplete controller sections must be refused");
            let message = err.to_string();
            assert!(
                message.contains(expected) || message.contains(&field_label(expected)),
                "error must mention {expected}: {message}"
            );
        }
    }

    #[test]
    fn any_enabled_homekit_controller_is_refused_under_side_by_side_readonly() {
        let raw = "[daemon]\nbus_id = \"home\"\nsafety_profile = \"side_by_side_readonly\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[[homekit_controllers]]\nenabled = true\ntarget = \"192.0.2.32:51827\"\npairing_store_path = \"wrath-data/two.json\"\nowned_prefix = \"/homekit/two\"\n";
        let err = DaemonConfig::from_toml_str_with_env(raw, |_| None)
            .expect_err("a write-capable controller must be refused under side_by_side_readonly");
        assert!(err.to_string().contains("side_by_side_readonly"));
    }

    /// A Vault-enabled base document every Wave 3 section is layered onto.
    const WAVE_THREE_BASE: &str = "[daemon]\nbus_id = \"home\"\nsafety_profile = \"standard\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n";

    /// One enabled Wave 3 section per case, each declaring its own Vault handle where the
    /// Adapter has a credential at all.
    const WAVE_THREE_SECTIONS: &[(&str, &str)] = &[
        (
            "tuya",
            "[tuya]\nenabled = true\n\n[[tuya.devices]]\nname = \"unit-tuya\"\nowned_prefix = \"/tuya/unit\"\nhost = \"192.168.0.85\"\nversion = \"3.4\"\ndevice_id = \"abc123\"\nsecret_handle = \"secret://tuya-unit\"\ndp_map = \"{\\\"bindings\\\":[{\\\"dp\\\":1,\\\"surface\\\":\\\"switch\\\"},{\\\"dp\\\":18,\\\"surface\\\":\\\"power\\\"}]}\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "frigate",
            "[frigate]\nenabled = true\n\n[[frigate.sources]]\nname = \"unit-frigate\"\nowned_prefix = \"/frigate/unit\"\nbackend = \"reolink\"\nhost = \"192.168.0.91\"\nchannel = 1\nsecret_handle = \"secret://frigate-unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "solar",
            "[solar]\nenabled = true\n\n[[solar.devices]]\nname = \"unit-solar\"\nowned_prefix = \"/solar/unit\"\ndialect = \"envoy\"\nhost = \"192.168.0.92\"\nsecret_handle = \"secret://solar-unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "ev",
            "[ev]\nenabled = true\n\n[[ev.chargers]]\nname = \"unit-ev\"\nowned_prefix = \"/ev/unit\"\ntransport = \"ocpp\"\nbind = \"192.168.0.86\"\nsecret_handle = \"secret://ev-unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "irrigation",
            "[irrigation]\nenabled = true\n\n[[irrigation.controllers]]\nname = \"unit-irrigation\"\nowned_prefix = \"/irrigation/unit\"\nhost = \"192.168.0.87\"\nsecret_handle = \"secret://irrigation-unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "vacuum",
            "[vacuum]\nenabled = true\n\n[[vacuum.robots]]\nname = \"unit-vacuum\"\nowned_prefix = \"/vacuum/unit\"\ndevice_base_url = \"http://192.168.0.88\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "ups",
            "[ups]\nenabled = true\nname = \"unit-ups\"\nowned_prefix = \"/ups/unit\"\ntargets = [\"192.168.0.93\", \"192.168.0.94:3493\"]\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
    ];

    #[test]
    fn wave_three_sections_parse_and_validate() {
        for (section, body) in WAVE_THREE_SECTIONS {
            let raw = format!("{WAVE_THREE_BASE}\n{body}");
            let config = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .unwrap_or_else(|err| panic!("[{section}] must validate: {err}"));
            match *section {
                "tuya" => {
                    let tuya = config.tuya.expect("tuya section");
                    assert!(tuya.enabled);
                    assert_eq!(tuya.devices.len(), 1);
                    assert_eq!(tuya.devices[0].version, "3.4");
                    assert_eq!(
                        tuya.devices[0].secret_handle.as_deref(),
                        Some("secret://tuya-unit")
                    );
                    // A redacted `Debug` must never render the handle.
                    assert!(!format!("{tuya:?}").contains("secret://tuya-unit"));
                }
                "frigate" => {
                    let frigate = config.frigate.expect("frigate section");
                    assert!(frigate.enabled);
                    assert_eq!(frigate.sources.len(), 1);
                    assert_eq!(frigate.sources[0].backend, "reolink");
                    assert_eq!(frigate.sources[0].channel, 1);
                    assert!(!format!("{frigate:?}").contains("secret://frigate-unit"));
                }
                "solar" => {
                    let solar = config.solar.expect("solar section");
                    assert!(solar.enabled);
                    assert_eq!(solar.devices.len(), 1);
                    assert_eq!(solar.devices[0].dialect, "envoy");
                    assert!(!format!("{solar:?}").contains("secret://solar-unit"));
                }
                "ev" => {
                    let ev = config.ev.expect("ev section");
                    assert!(ev.enabled);
                    assert_eq!(ev.chargers.len(), 1);
                    assert_eq!(ev.chargers[0].transport, "ocpp");
                    assert!(!format!("{ev:?}").contains("secret://ev-unit"));
                }
                "irrigation" => {
                    let irrigation = config.irrigation.expect("irrigation section");
                    assert!(irrigation.enabled);
                    assert_eq!(irrigation.controllers.len(), 1);
                    assert!(!format!("{irrigation:?}").contains("secret://irrigation-unit"));
                }
                "vacuum" => {
                    let vacuum = config.vacuum.expect("vacuum section");
                    assert!(vacuum.enabled);
                    assert_eq!(vacuum.robots.len(), 1);
                    assert_eq!(vacuum.robots[0].device_base_url, "http://192.168.0.88");
                }
                "ups" => {
                    let ups = config.ups.expect("ups section");
                    assert!(ups.enabled);
                    assert_eq!(ups.targets.len(), 2);
                }
                other => panic!("unexpected section {other}"),
            }
        }
    }

    #[test]
    fn wave_three_secret_handles_require_a_vault() {
        for (section, body) in WAVE_THREE_SECTIONS
            .iter()
            .filter(|(_, body)| body.contains("secret://"))
        {
            // The same section without a Vault must fail closed rather than start an Adapter
            // whose credential can never be resolved.
            let raw = format!(
                "[daemon]\nbus_id = \"home\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n{body}"
            );
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a secret handle with no Vault must be refused");
            assert!(
                err.to_string().contains("requires [vault]"),
                "[{section}] must name the Vault requirement: {err}"
            );
        }
    }

    #[test]
    fn wave_three_sections_refuse_a_non_local_endpoint() {
        let cases = [
            (
                "tuya",
                "[tuya]\nenabled = true\n\n[[tuya.devices]]\nname = \"unit-tuya\"\nowned_prefix = \"/tuya/unit\"\nhost = \"203.0.113.10\"\nsecret_handle = \"secret://tuya-unit\"\ndp_map = \"{\\\"bindings\\\":[{\\\"dp\\\":1,\\\"surface\\\":\\\"switch\\\"}]}\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "tuya.devices[0].host",
            ),
            (
                "frigate",
                "[frigate]\nenabled = true\n\n[[frigate.sources]]\nname = \"unit-frigate\"\nowned_prefix = \"/frigate/unit\"\nbackend = \"frigate\"\nhost = \"203.0.113.10\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "frigate.sources[0].host",
            ),
            (
                "solar",
                "[solar]\nenabled = true\n\n[[solar.devices]]\nname = \"unit-solar\"\nowned_prefix = \"/solar/unit\"\ndialect = \"sunspec\"\nhost = \"203.0.113.10\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "solar.devices[0].host",
            ),
            (
                "ev",
                "[ev]\nenabled = true\n\n[[ev.chargers]]\nname = \"unit-ev\"\nowned_prefix = \"/ev/unit\"\ntransport = \"openevse\"\nhost = \"203.0.113.10\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "ev.chargers[0].host",
            ),
            (
                "irrigation",
                "[irrigation]\nenabled = true\n\n[[irrigation.controllers]]\nname = \"unit-irrigation\"\nowned_prefix = \"/irrigation/unit\"\nhost = \"203.0.113.10\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "irrigation.controllers[0].host",
            ),
            (
                "vacuum",
                "[vacuum]\nenabled = true\n\n[[vacuum.robots]]\nname = \"unit-vacuum\"\nowned_prefix = \"/vacuum/unit\"\ndevice_base_url = \"http://192.168.0.88/api\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "vacuum.robots[0].device_base_url",
            ),
            (
                "ups",
                "[ups]\nenabled = true\nname = \"unit-ups\"\nowned_prefix = \"/ups/unit\"\ntargets = [\"203.0.113.10\"]\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
                "ups.targets[0]",
            ),
        ];

        for (section, body, expected) in cases {
            let raw = format!("{WAVE_THREE_BASE}\n{body}");
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a non-local endpoint must fail closed");
            let message = err.to_string();
            assert!(
                message.contains(expected),
                "[{section}] error must mention {expected}: {message}"
            );
        }
    }

    #[test]
    fn wave_three_sections_refuse_a_public_egress_cidr() {
        for (section, body) in WAVE_THREE_SECTIONS {
            let raw =
                format!("{WAVE_THREE_BASE}\n{body}").replace("192.168.0.0/16", "0.0.0.0/0");
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a public egress CIDR must be refused");
            assert!(
                err.to_string().contains("allowed_cidrs"),
                "[{section}] error must name allowed_cidrs: {err}"
            );
        }
    }

    /// A Vault-enabled base document every Wave 5 section is layered onto.
    const WAVE_FIVE_BASE: &str = "[daemon]\nbus_id = \"home\"\nsafety_profile = \"standard\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n\n[vault]\nenabled = true\npath = \"/var/lib/wrath-unit/vault.bin\"\npassphrase = \"${WRATH_ROOT_TOKEN}\"\n";

    /// One enabled Wave 5 section per case, each declaring its own Vault handle where the
    /// Adapter has a credential at all.
    const WAVE_FIVE_SECTIONS: &[(&str, &str)] = &[
        (
            "nest",
            "[nest]\nenabled = true\nname = \"unit-nest\"\nowned_prefix = \"/nest/unit\"\nproject_id = \"unit-project\"\nsecret_handle = \"secret://nest-unit\"\n",
        ),
        (
            "sonoff",
            "[sonoff]\nenabled = true\n\n[[sonoff.devices]]\nname = \"unit-sonoff\"\nowned_prefix = \"/sonoff/unit\"\nhost = \"192.168.0.95\"\ndevice_id = \"1000abc\"\nsealed = true\nsecret_handle = \"secret://sonoff-unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "meross",
            "[meross]\nenabled = true\n\n[[meross.devices]]\nname = \"unit-meross\"\nowned_prefix = \"/meross/unit\"\nhost = \"192.168.0.96\"\ngarage_channels = 1\nsecret_handle = \"secret://meross-unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "govee",
            "[govee]\nenabled = true\nname = \"unit-govee\"\nowned_prefix = \"/govee/unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "wiz",
            "[wiz]\nenabled = true\nallowed_cidrs = [\"192.168.0.0/16\"]\nlights = [{ id = \"porch\", target = \"192.168.1.40:38899\" }]\n",
        ),
        (
            "bambu",
            "[bambu]\nenabled = true\n\n[[bambu.printers]]\nname = \"unit-bambu\"\nowned_prefix = \"/bambu/unit\"\nhost = \"192.168.0.97\"\nserial = \"01S00C123456789\"\naccess_code_handle = \"secret://bambu-unit\"\ntls_insecure = true\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
        (
            "hvac",
            "[hvac]\nenabled = true\n\n[[hvac.controllers]]\nname = \"unit-hvac\"\nowned_prefix = \"/hvac/unit\"\nkind = \"midea\"\nhost = \"192.168.0.98\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n",
        ),
    ];

    #[test]
    fn wave_five_sections_parse_and_validate() {
        for (section, body) in WAVE_FIVE_SECTIONS {
            let raw = format!("{WAVE_FIVE_BASE}\n{body}");
            let config = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .unwrap_or_else(|err| panic!("[{section}] must validate: {err}"));
            match *section {
                "nest" => {
                    let nest = config.nest.expect("nest section");
                    assert!(nest.enabled);
                    assert_eq!(nest.project_id, "unit-project");
                    // The handle is a name; the redacting Debug never prints a value.
                    assert!(!format!("{nest:?}").contains("secret://nest-unit"));
                }
                "sonoff" => {
                    let sonoff = config.sonoff.expect("sonoff section");
                    assert!(sonoff.enabled);
                    assert_eq!(sonoff.devices.len(), 1);
                    assert!(sonoff.devices[0].sealed);
                    assert!(!format!("{sonoff:?}").contains("secret://sonoff-unit"));
                }
                "meross" => {
                    let meross = config.meross.expect("meross section");
                    assert!(meross.enabled);
                    assert_eq!(meross.devices.len(), 1);
                    assert_eq!(meross.devices[0].garage_channels, 1);
                    assert!(!format!("{meross:?}").contains("secret://meross-unit"));
                }
                "govee" => {
                    let govee = config.govee.expect("govee section");
                    assert!(govee.enabled);
                    assert_eq!(govee.command_port, wrath_adapter_govee::GOVEE_COMMAND_PORT);
                }
                "wiz" => {
                    let wiz = config.wiz.expect("wiz section");
                    assert!(wiz.enabled);
                    assert_eq!(wiz.bind_addr, "0.0.0.0:0");
                    assert_eq!(wiz.lights.len(), 1);
                    assert_eq!(wiz.lights[0].target, "192.168.1.40:38899");
                }
                "bambu" => {
                    let bambu = config.bambu.expect("bambu section");
                    assert!(bambu.enabled);
                    assert_eq!(bambu.printers.len(), 1);
                    assert_eq!(bambu.printers[0].port, 8883);
                    assert!(!format!("{bambu:?}").contains("secret://bambu-unit"));
                }
                "hvac" => {
                    let hvac = config.hvac.expect("hvac section");
                    assert!(hvac.enabled);
                    assert_eq!(hvac.controllers.len(), 1);
                    assert_eq!(hvac.controllers[0].kind, "midea");
                }
                other => panic!("unexpected section {other}"),
            }
        }
    }

    #[test]
    fn wave_five_secret_handles_require_a_vault() {
        for (section, body) in WAVE_FIVE_SECTIONS
            .iter()
            .filter(|(_, body)| body.contains("secret://"))
        {
            // The same section without a Vault must fail closed rather than start an Adapter
            // whose credential can never be resolved.
            let raw = format!(
                "[daemon]\nbus_id = \"home\"\ndata_dir = \"/var/lib/wrath-unit\"\nstate_db = \"/var/lib/wrath-unit/state.db\"\n{body}"
            );
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a secret handle with no Vault must be refused");
            assert!(
                err.to_string().contains("requires [vault]"),
                "[{section}] must name the Vault requirement: {err}"
            );
        }
    }

    #[test]
    fn wave_five_sections_are_refused_under_side_by_side_readonly() {
        for (section, body) in WAVE_FIVE_SECTIONS {
            let raw = format!("{WAVE_FIVE_BASE}\n{body}").replace(
                "safety_profile = \"standard\"",
                "safety_profile = \"side_by_side_readonly\"",
            );
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a write-capable Adapter must be refused under side_by_side_readonly");
            let message = err.to_string();
            assert!(
                message.contains("side_by_side_readonly"),
                "[{section}] must name the profile: {message}"
            );
        }
    }

    #[test]
    fn wave_five_sections_refuse_a_public_egress_cidr() {
        for (section, body) in WAVE_FIVE_SECTIONS {
            if !body.contains("allowed_cidrs") {
                continue;
            }
            let raw = format!("{WAVE_FIVE_BASE}\n{body}").replace("192.168.0.0/16", "0.0.0.0/0");
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a public egress CIDR must be refused");
            assert!(
                err.to_string().contains("allowed_cidrs"),
                "[{section}] error must name allowed_cidrs: {err}"
            );
        }
    }

    #[test]
    fn wave_five_local_sections_refuse_a_non_local_endpoint() {
        for (section, body) in WAVE_FIVE_SECTIONS {
            if !body.contains("host = \"192.168.0.") {
                continue;
            }
            let mut raw = format!("{WAVE_FIVE_BASE}\n{body}");
            for host in ["95", "96", "97", "98"] {
                raw = raw.replace(
                    &format!("host = \"192.168.0.{host}\""),
                    "host = \"203.0.113.10\"",
                );
            }
            let err = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
                .expect_err("a non-local endpoint must fail closed");
            assert!(
                err.to_string().contains(".host"),
                "[{section}] error must name the host field: {err}"
            );
        }
    }

    fn wave_five_bambu(printer_extra: &str) -> String {
        format!(
            "{WAVE_FIVE_BASE}\n[bambu]\nenabled = true\n\n[[bambu.printers]]\nname = \"unit-bambu\"\nowned_prefix = \"/bambu/unit\"\nhost = \"192.168.0.97\"\nserial = \"01S00C123456789\"\naccess_code_handle = \"secret://bambu-unit\"\nallowed_cidrs = [\"192.168.0.0/16\"]\n{printer_extra}"
        )
    }

    #[test]
    fn bambu_tls_defaults_secure_and_requires_pinning_or_an_explicit_opt_out() {
        assert!(!BambuPrinter::default().tls_insecure);

        let unpinned =
            DaemonConfig::from_toml_str_with_env(&wave_five_bambu(""), secret_env_lookup)
                .expect_err(
                    "an enabled printer with neither pinning nor tls_insecure must be refused",
                );
        assert!(
            unpinned.to_string().contains("pinned_ca_pem_path"),
            "the refusal must name the pinning field: {unpinned}"
        );

        let pinned = DaemonConfig::from_toml_str_with_env(
            &wave_five_bambu("pinned_ca_pem_path = \"/etc/wrath/bambu-ca.pem\"\n"),
            secret_env_lookup,
        )
        .expect("a pinned CA path must validate cleanly");
        assert_eq!(
            pinned.bambu.expect("bambu section").printers[0]
                .pinned_ca_pem_path
                .as_deref(),
            Some("/etc/wrath/bambu-ca.pem")
        );

        let insecure = DaemonConfig::from_toml_str_with_env(
            &wave_five_bambu("tls_insecure = true\n"),
            secret_env_lookup,
        )
        .expect("an explicit insecure opt-out must validate");
        assert!(insecure.bambu.expect("bambu section").printers[0].tls_insecure);

        let conflicting = DaemonConfig::from_toml_str_with_env(
            &wave_five_bambu(
                "pinned_ca_pem_path = \"/etc/wrath/bambu-ca.pem\"\ntls_insecure = true\n",
            ),
            secret_env_lookup,
        )
        .expect_err("pinning and the insecure opt-out must not both be set");
        assert!(conflicting.to_string().contains("more than one"));

        // A certificate saved on first use is a pin of its own.
        let pin = "ab".repeat(32);
        let pinned = DaemonConfig::from_toml_str_with_env(
            &wave_five_bambu(&format!("pinned_cert_sha256 = \"{pin}\"\n")),
            secret_env_lookup,
        )
        .expect("a saved certificate pin must validate");
        assert_eq!(
            pinned.bambu.expect("bambu section").printers[0]
                .pinned_cert_sha256
                .as_deref(),
            Some(pin.as_str())
        );
        for bad in ["pinned_cert_sha256 = \"not-a-pin\"\n".to_string(), format!("pinned_cert_sha256 = \"{pin}\"\ntls_insecure = true\n")] {
            assert!(
                DaemonConfig::from_toml_str_with_env(&wave_five_bambu(&bad), secret_env_lookup).is_err(),
                "{bad}"
            );
        }
    }

    fn wave_two_alarm(users: &str) -> String {
        format!(
            "{WAVE_TWO_BASE}\n[alarm]\nenabled = true\nname = \"unit-alarm\"\nowned_prefix = \"/security\"\nrequire_pin_to_disarm = true\n{users}"
        )
    }

    #[test]
    fn alarm_section_wires_user_slots_without_plaintext_pins() {
        let raw = wave_two_alarm(
            "\n[[alarm.users]]\nslot_id = \"1\"\nname = \"Resident\"\npin_secret_handle = \"secret://alarm-user-1\"\n",
        );
        let config = DaemonConfig::from_toml_str_with_env(&raw, secret_env_lookup)
            .expect("a Vault-backed PIN slot must validate");
        let alarm = config.alarm.expect("alarm section");
        assert_eq!(alarm.users.len(), 1);
        assert_eq!(alarm.users[0].slot_id, "1");
        assert!(alarm.require_pin_to_disarm);
        assert!(!format!("{alarm:?}").contains("secret://alarm-user-1"));

        let plaintext_handle = DaemonConfig::from_toml_str_with_env(
            &wave_two_alarm("\n[[alarm.users]]\nslot_id = \"1\"\npin_secret_handle = \"1234\"\n"),
            secret_env_lookup,
        )
        .expect_err("a raw PIN in pin_secret_handle must be refused");
        assert!(plaintext_handle.to_string().contains("secret://"));

        let plaintext_hash = DaemonConfig::from_toml_str_with_env(
            &wave_two_alarm("\n[[alarm.users]]\nslot_id = \"1\"\npin_hash = \"1234\"\n"),
            secret_env_lookup,
        )
        .expect_err("a raw PIN in pin_hash must be refused");
        assert!(plaintext_hash.to_string().contains("PinHash"));

        let salt = vec!["1"; 16].join(",");
        let digest = vec!["2"; 32].join(",");
        let hash_json =
            format!("{{\"version\":1,\"rounds\":4096,\"salt\":[{salt}],\"digest\":[{digest}]}}");
        let inline = DaemonConfig::from_toml_str_with_env(
            &wave_two_alarm(&format!(
                "\n[[alarm.users]]\nslot_id = \"2\"\npin_hash = {hash_json:?}\n"
            )),
            secret_env_lookup,
        )
        .expect("a serialized PinHash must validate");
        let alarm = inline.alarm.expect("alarm section");
        assert_eq!(alarm.users.len(), 1);
        assert_eq!(alarm.users[0].slot_id, "2");
    }

    #[test]
    fn discovery_section_defaults_and_legacy_configs() {
        let def = DiscoverySection::default();
        assert_eq!(def.max_active_candidates, 128);
        assert!(def.search);

        // Existing configs without `search` and with lower `max_active_candidates` remain valid.
        let legacy = DaemonConfig::from_toml_str_with_env(
            "[daemon]\ndata_dir = \"/tmp/t\"\n[discovery]\nenabled = true\nmdns = true\nssdp = false\nmax_active_candidates = 32\n",
            secret_env_lookup,
        )
        .expect("legacy discovery config parses");
        let disc = legacy.discovery.expect("discovery section");
        assert_eq!(disc.max_active_candidates, 32);
        assert!(disc.search);

        // Active search can be explicitly disabled.
        let passive = DaemonConfig::from_toml_str_with_env(
            "[daemon]\ndata_dir = \"/tmp/t\"\n[discovery]\nenabled = true\nsearch = false\n",
            secret_env_lookup,
        )
        .expect("passive discovery config parses");
        let disc = passive.discovery.expect("discovery section");
        assert_eq!(disc.max_active_candidates, 128);
        assert!(!disc.search);
    }
}
