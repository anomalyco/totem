//! Declarative configuration for the Totem daemon.
//!
//! Configuration is TOML. Secrets are **never** stored as plaintext literals in
//! the file. Two reference styles are enforced, per field:
//!
//! - Every field in [`SECRET_FIELDS`] — `daemon.root_token`, `vault.passphrase`,
//!   `ha_bridge.token`, `hue.application_key`, `mqtt.password`,
//!   `federation.edge.bearer_token`, `homekit.setup_code`,
//!   `homekit_controller.setup_code` and `esphome.encryption_key` — must be an
//!   `${ENV_VAR}` placeholder expanded from the process environment. A literal
//!   value, or a `secret://` handle, is rejected before deserialization.
//! - The dedicated handle fields `aladdin.secret_handle`,
//!   `notify.channels[].secret_handle` and
//!   `notify.channels[].user_secret_handle` must instead be opaque `secret://`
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

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use totem_adapter_flow::FlowSpec;
use totem_core::is_strictly_local_cidr;

/// Default loopback port the Totem HTTP API binds to.
pub const DEFAULT_BIND_PORT: u16 = 8787;

/// Default HomeKit accessory-server port used by the bridge scope.
pub const DEFAULT_HOMEKIT_PORT: u16 = 51826;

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
    &["federation", "edge", "bearer_token"],
    &["homekit", "setup_code"],
    &["homekit_controller", "setup_code"],
    &["esphome", "encryption_key"],
];

const REDACTED: &str = "[REDACTED]";

/// House-safety profile that governs how much the daemon may write.
///
/// [`SafetyProfile::Standard`] is a normal Totem installation: the daemon owns
/// the Paths it mounts and writes Events into them.
///
/// [`SafetyProfile::SideBySideReadonly`] is the "mirror an existing controller,
/// never touch it" mode: every upstream Adapter must be passive, so the existing
/// house system stays untouched and can be reverted instantly by stopping the
/// daemon. [`DaemonConfig::validate`] fails closed when a write-capable section
/// is enabled under this profile. The only sections allowed to be enabled are:
///
/// - passive / read-only / onboarding Adapters: `vault`, `recorder`, `clock`,
///   `sun`, `discovery`, `setup`, `presence`, `energy` and `notify`;
/// - `ha_bridge` with `read_only = true`.
///
/// `setup` is optional in this mode. Its steps only contact strictly local
/// targets, but a Hue or Lutron link-button pairing still presses the local
/// bridge's pairing button and stores the local bridge key it hands back, so
/// leave it disabled when the house system must stay completely untouched.
///
/// Everything that can write to, or actuate, the house is refused: `flows`,
/// `hue`, `lutron`, `insteon`, `homekit`, `homekit_controller`, `mqtt`,
/// `esphome`, `zwave`, `matter`, `aladdin`, `federation.hub` and
/// `federation.edge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SafetyProfile {
    /// Normal operation: Totem may write to the Paths it owns.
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
    /// The document is not valid TOML or does not match the schema.
    #[error("invalid TOML configuration: {0}")]
    Parse(#[from] toml::de::Error),
    /// An environment placeholder is malformed (bad name, unclosed brace).
    #[error("invalid environment variable placeholder: {0}")]
    InvalidEnvSyntax(String),
    /// A required environment variable is unset or empty and has no default.
    #[error("required environment variable '{0}' is not set")]
    MissingEnvVar(String),
    /// A secret-bearing field contained a literal value or unresolved reference.
    #[error(
        "plaintext or unresolved secret in configuration field '{field}': use an ${{ENV_VAR}} placeholder"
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
        if !is_strict_env_placeholder(trimmed) {
            return Err(ConfigError::PlaintextSecretInConfig {
                field: path.join("."),
            });
        }
    }

    reject_plaintext_presence_webhook_secrets(root)?;

    Ok(())
}

/// Rejects literal per-person presence webhook secrets.
///
/// `presence.webhook_secrets` is a table of named HMAC keys, so the generic
/// typed-path check cannot enumerate it. Every non-empty value MUST be a strict
/// `${ENV_VAR}` placeholder; a literal key or a `secret://` handle is refused
/// here because a raw shared secret in the file is unrecoverable from history.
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
        if !is_strict_env_placeholder(trimmed) {
            return Err(ConfigError::PlaintextSecretInConfig { field });
        }
    }

    Ok(())
}

fn expand_value<F>(value: &mut toml::Value, lookup: &F) -> Result<(), ConfigError>
where
    F: Fn(&str) -> Option<String> + ?Sized,
{
    match value {
        toml::Value::String(text) => {
            let expanded = expand_inner(text, lookup)?;
            *text = expanded;
        }
        toml::Value::Array(items) => {
            for item in items.iter_mut() {
                expand_value(item, lookup)?;
            }
        }
        toml::Value::Table(table) => {
            for (_, item) in table.iter_mut() {
                expand_value(item, lookup)?;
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
    /// Core daemon identity and storage settings.
    pub daemon: DaemonSection,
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
    pub homekit_controller: Option<HomeKitControllerSection>,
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
}

impl DaemonConfig {
    /// Loads and validates a configuration file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parses and validates a configuration document, expanding placeholders
    /// from the process environment.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        Self::from_toml_str_with_env(raw, |name| std::env::var(name).ok())
    }

    /// Parses and validates a configuration document using a caller-supplied
    /// environment lookup.
    ///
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
        let mut value: toml::Value = toml::from_str(raw)?;
        reject_plaintext_secrets(&value)?;
        expand_value(&mut value, &lookup)?;
        let config: Self = value.try_into()?;
        config.validate()?;
        Ok(config)
    }

    /// Returns a commented starter document for `data_dir`.
    ///
    /// The template references `${TOTEM_ROOT_TOKEN}` and
    /// `${TOTEM_VAULT_PASSPHRASE}` so no secret is ever written to disk.
    pub fn default_template(data_dir: &str) -> String {
        let data_dir = toml_basic_escape(data_dir);
        format!(
            r#"# Totem daemon configuration.
#
# Secrets are NEVER written here. Set them in the service environment:
#   TOTEM_ROOT_TOKEN          root bearer token for the local API
#   TOTEM_VAULT_PASSPHRASE    passphrase that seals the Vault at rest
#
# Token/key fields (daemon.root_token, vault.passphrase, ha_bridge.token, ...)
# require an ${{ENV_VAR}} placeholder; a literal is rejected at startup.
# Vault handle fields (aladdin.secret_handle, notify.channels[].secret_handle,
# notify.channels[].user_secret_handle) require a secret:// reference instead.

[daemon]
bus_id = "home"
bind_addr = "127.0.0.1:{DEFAULT_BIND_PORT}"
data_dir = "{data_dir}"
state_db = "{data_dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "info"
# House-safety profile.
#   "standard"              Totem owns the Paths it mounts and may write to them.
#   "side_by_side_readonly" Mirror an existing controller with zero writes to
#                           the house. Only passive sections may be enabled:
#                           vault, recorder, clock, sun, discovery, setup,
#                           presence, energy, notify, plus ha_bridge with
#                           read_only = true. Enabling a write Adapter (flows,
#                           hue, lutron, insteon, homekit, homekit_controller,
#                           mqtt, esphome, zwave, matter, aladdin,
#                           federation.hub, federation.edge) fails validation.
safety_profile = "standard"

[vault]
enabled = true
path = "{data_dir}/vault.bin"
passphrase = "${{TOTEM_VAULT_PASSPHRASE}}"

[recorder]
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

[sun]
enabled = false
latitude = 0.0
longitude = 0.0
clock_glob = "/adapters/clock/**"
emit_on_start = false

[flows]
enabled = true
max_concurrent_requests = 64
definitions = []

[discovery]
enabled = true
mdns = true
ssdp = false
max_active_candidates = 32

[setup]
# Guided multi-step onboarding: surfaces the unverified discovery candidates the
# discovery Adapter found and walks an operator through the steps that configure
# one of them, sealing the credentials those steps collect into the Vault. It
# never invents Grants or Things, so a candidate only goes live through an
# explicit operator action elsewhere. Disabled here so freshly generated
# configuration is opt-in; enable it explicitly for first-run onboarding.
# allowed_cidrs lists the strictly local targets the onboarding pairing/bridge
# steps may contact - it is not a client access ACL.
enabled = false
owned_prefix = "/adapters/setup"
allowed_cidrs = ["127.0.0.1/32", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
max_active_flows = 32
max_discovered_candidates = 128
"#
        )
    }

    /// Checks semantic invariants that typed deserialization cannot express.
    pub fn validate(&self) -> Result<(), ConfigError> {
        require_non_empty(&self.daemon.bus_id, "daemon.bus_id")?;
        if self.daemon.bus_id.len() > 128 {
            return Err(ConfigError::Validation(
                "daemon.bus_id must be at most 128 bytes".to_string(),
            ));
        }
        require_non_empty(&self.daemon.log_level, "daemon.log_level")?;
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

        if let Some(vault) = &self.vault {
            if vault.enabled {
                if vault.path.as_os_str().is_empty() {
                    return Err(ConfigError::Validation(
                        "vault.path must not be empty when the Vault is enabled".to_string(),
                    ));
                }
                match vault.passphrase.as_deref() {
                    Some(p) if !p.trim().is_empty() => {}
                    _ => {
                        return Err(ConfigError::Validation(
                            "vault.passphrase must be set via ${ENV_VAR} when the Vault is enabled"
                                .to_string(),
                        ));
                    }
                }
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
                    "[{section}] writes to or actuates the house and must not be enabled when daemon.safety_profile is 'side_by_side_readonly'; allowed sections are vault, recorder, clock, sun, discovery, setup, presence, energy, notify, and [ha_bridge] with read_only = true"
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
            }
        }

        if let Some(insteon) = &self.insteon {
            if insteon.enabled {
                require_non_empty(&insteon.serial_port, "insteon.serial_port")?;
                require_path_prefix(&insteon.owned_prefix, "insteon.owned_prefix")?;
            }
        }

        if let Some(homekit) = &self.homekit {
            if homekit.enabled {
                require_non_empty(&homekit.bridge_name, "homekit.bridge_name")?;
                require_non_empty(&homekit.host_name, "homekit.host_name")?;
                require_non_empty(&homekit.setup_code, "homekit.setup_code")?;
                validate_homekit_setup_code(&homekit.setup_code)?;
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
            }
        }

        if let Some(aladdin) = &self.aladdin {
            if aladdin.enabled {
                require_non_empty(&aladdin.api_base_url, "aladdin.api_base_url")?;
                require_non_empty(&aladdin.clock_glob, "aladdin.clock_glob")?;
            }
            if (aladdin.enabled || !aladdin.secret_handle.trim().is_empty())
                && !aladdin.secret_handle.starts_with(SECRET_REFERENCE_PREFIX)
            {
                return Err(ConfigError::Validation(
                    "aladdin.secret_handle must be a secret:// Vault reference".to_string(),
                ));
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
            if controller.enabled {
                if controller.target.is_none() {
                    return Err(ConfigError::Validation(
                        "homekit_controller.target must be set when the Adapter is enabled"
                            .to_string(),
                    ));
                }
                require_non_empty(
                    &controller.accessory_label,
                    "homekit_controller.accessory_label",
                )?;
                require_non_empty(
                    &controller.controller_id,
                    "homekit_controller.controller_id",
                )?;
                if controller.pairing_store_path.as_os_str().is_empty() {
                    return Err(ConfigError::Validation(
                        "homekit_controller.pairing_store_path must not be empty".to_string(),
                    ));
                }
                require_path_prefix(&controller.owned_prefix, "homekit_controller.owned_prefix")?;
                if let Some(code) = &controller.setup_code {
                    if !code.trim().is_empty() {
                        validate_homekit_setup_code(code)?;
                    }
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
                require_non_empty(&matter.ws_url, "matter.ws_url")?;
                require_path_prefix(&matter.owned_prefix, "matter.owned_prefix")?;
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
                if !(-720..=840).contains(&energy.utc_offset_minutes) {
                    return Err(ConfigError::Validation(format!(
                        "energy.utc_offset_minutes ({}) must be in [-720, 840]",
                        energy.utc_offset_minutes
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

        Ok(())
    }
}

/// Name of the first enabled section that can write to, or actuate, the house.
///
/// [`DaemonConfig::validate`] refuses any of these under
/// [`SafetyProfile::SideBySideReadonly`]. Passive / read-only / onboarding
/// sections (`vault`, `recorder`, `clock`, `sun`, `discovery`, `setup`,
/// `presence`, `energy`, `notify`, and `ha_bridge` with `read_only = true`) are
/// deliberately absent from this list.
fn first_write_adapter_section(config: &DaemonConfig) -> Option<&'static str> {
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

    let candidates: [(&'static str, bool); 13] = [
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
                .is_some_and(|s| s.enabled),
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

fn require_secret_handle(value: Option<&str>, field: &str) -> Result<(), ConfigError> {
    if let Some(handle) = value {
        if !handle.trim().is_empty() && !handle.starts_with(SECRET_REFERENCE_PREFIX) {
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
    /// House-safety profile: `standard` or `side_by_side_readonly`.
    pub safety_profile: SafetyProfile,
}

impl Default for DaemonSection {
    fn default() -> Self {
        Self {
            bus_id: "totem".to_string(),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], DEFAULT_BIND_PORT)),
            data_dir: PathBuf::from("totem-data"),
            state_db: PathBuf::from("totem-data/state.db"),
            root_token: None,
            root_token_file: None,
            log_level: "info".to_string(),
            safety_profile: SafetyProfile::Standard,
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
            .field("safety_profile", &self.safety_profile)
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
            path: PathBuf::from("totem-data/vault.db"),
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
    /// Path prefix this Adapter owns on the Totem tree.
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
    /// Path prefix this Adapter owns on the Totem tree.
    pub owned_prefix: String,
    /// CIDR ranges the bridge may resolve to.
    pub allowed_cidrs: Vec<String>,
    /// Optional pinned CA certificate for the bridge.
    pub pinned_ca_pem_path: Option<PathBuf>,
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
    /// Path prefix this Adapter owns on the Totem tree.
    pub owned_prefix: String,
    /// CA certificate used to verify the processor.
    pub ca_cert_path: PathBuf,
    /// Client certificate presented to the processor.
    pub client_cert_path: PathBuf,
    /// Client private key presented to the processor.
    pub client_key_path: PathBuf,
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
    /// Path prefix this Adapter owns on the Totem tree.
    pub owned_prefix: String,
    /// Optional mapping from Insteon hex address (`"aa.bb.cc"`) to an explicit room/name Path.
    pub devices: std::collections::BTreeMap<String, String>,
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
    /// Path prefix this Adapter owns on the Totem tree.
    pub scope: String,
    /// Whether to advertise the bridge over mDNS.
    pub advertise_mdns: bool,
}

impl Default for HomeKitSection {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: SocketAddr::from(([127, 0, 0, 1], DEFAULT_HOMEKIT_PORT)),
            bridge_name: "Totem".to_string(),
            host_name: "totem-bridge".to_string(),
            setup_code: String::new(),
            pairing_store_path: PathBuf::from("totem-data/homekit-pairings.json"),
            scope: "/rooms/**".to_string(),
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
    /// Path prefix this Adapter owns on the Totem tree.
    pub owned_prefix: String,
    /// CIDR ranges the broker may resolve to.
    pub allowed_cidrs: Vec<String>,
}

impl Default for MqttSection {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 1883,
            client_id: "totem-daemon".to_string(),
            username: None,
            password: None,
            discovery_prefix: "totem".to_string(),
            owned_prefix: "/mqtt".to_string(),
            allowed_cidrs: Vec::new(),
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
    /// API dialect: `"legacy_rest"` (default) or `"genie_oauth2"`.
    pub api_mode: String,
    /// API base URL of the bridge or Genie cloud endpoint.
    pub api_base_url: String,
    /// Vault reference holding the account secret handle.
    pub secret_handle: String,
    /// Hosts the bridge may resolve to.
    pub allowed_hosts: Vec<String>,
    /// Clock Event glob that refreshes door state.
    pub clock_glob: String,
    /// Door identifiers opened at startup.
    pub initial_doors: Vec<String>,
}

impl Default for AladdinSection {
    fn default() -> Self {
        Self {
            enabled: false,
            api_mode: "legacy_rest".to_string(),
            api_base_url: String::new(),
            secret_handle: "secret://vault/aladdin".to_string(),
            allowed_hosts: Vec::new(),
            clock_glob: "/adapters/clock/**".to_string(),
            initial_doors: Vec::new(),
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
    /// Cap on concurrently tracked discovery candidates.
    pub max_active_candidates: usize,
}

impl Default for DiscoverySection {
    fn default() -> Self {
        Self {
            enabled: false,
            mdns: true,
            ssdp: true,
            max_active_candidates: 64,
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
/// elsewhere. It is disabled in the generated template (`totemd init` writes
/// `enabled = false`); enabling it is an explicit opt-in. Under
/// [`SafetyProfile::SideBySideReadonly`] it is optional: it may be enabled, but
/// a Hue or Lutron link-button pairing still presses the local bridge button
/// and stores the local bridge key it returns.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SetupSection {
    /// Whether the setup Adapter is started.
    pub enabled: bool,
    /// Path prefix this Adapter owns on the Totem tree.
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
/// This is the reverse of the HomeKit bridge: Totem *pairs with* an existing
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
    /// Path prefix this Adapter owns on the Totem tree.
    pub owned_prefix: String,
}

impl Default for HomeKitControllerSection {
    fn default() -> Self {
        Self {
            enabled: false,
            target: None,
            setup_code: None,
            accessory_label: "homekit-accessory".to_string(),
            controller_id: "totem-controller".to_string(),
            pairing_store_path: PathBuf::from("totem-data/homekit-controller-pairings.json"),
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
    /// Path prefix this Adapter owns on the Totem tree.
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
    /// Path prefix this Adapter owns on the Totem tree.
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

/// Matter WebSocket Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct MatterSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// WebSocket endpoint of the Matter controller bridge.
    pub ws_url: String,
    /// Path prefix this Adapter owns on the Totem tree.
    pub owned_prefix: String,
    /// CIDR ranges the endpoint may resolve to.
    pub allowed_cidrs: Vec<String>,
}

impl Default for MatterSection {
    fn default() -> Self {
        Self {
            enabled: false,
            ws_url: "ws://127.0.0.1:5580/ws".to_string(),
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
    /// Path prefix this Adapter owns on the Totem tree.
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
    /// Path prefix this Adapter owns on the Totem tree.
    pub owned_prefix: String,
    /// Tracked person slugs.
    pub people: Vec<String>,
    /// Clock Event glob that drives staleness evaluation.
    pub clock_glob: Option<String>,
    /// Geofence zones.
    pub zones: Vec<PresenceZoneConfig>,
    /// Optional local bind address for the signed webhook.
    pub webhook_bind: Option<SocketAddr>,
    /// Per-person HMAC secrets. Every value must be an `${ENV_VAR}` placeholder.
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
    /// Path prefix this Adapter owns on the Totem tree.
    pub owned_prefix: String,
    /// Path glob of Events that carry meter readings.
    pub subscribe_glob: String,
    /// ISO 4217 currency code used in rolled-up Facts.
    pub currency: String,
    /// Local UTC offset in minutes, used to bucket readings by day.
    pub utc_offset_minutes: i32,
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

impl Default for EnergySection {
    fn default() -> Self {
        Self {
            enabled: false,
            owned_prefix: "/adapters/energy".to_string(),
            subscribe_glob: "/**".to_string(),
            currency: "USD".to_string(),
            utc_offset_minutes: 0,
            default_import_rate: 0.15,
            default_export_rate: 0.05,
            emit_on_update: true,
            allow_self_declared_roles: false,
            bindings: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_lookup(name: &str) -> Option<String> {
        match name {
            "TOTEM_ROOT_TOKEN" => Some("test-root-token".to_string()),
            "TOTEM_VAULT_PASSPHRASE" => Some("correct horse battery".to_string()),
            "BUS_ID" => Some("home".to_string()),
            _ => None,
        }
    }

    fn minimal_toml(extra: &str) -> String {
        format!("[daemon]\nbus_id = \"home\"\n{extra}")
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
                "[daemon]\nroot_token = \"totem_root_literal\"\n",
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

        // Enabled Vault without passphrase must fail closed (never silently degrade to in-memory).
        let no_vault_pass = "[vault]\nenabled = true\n";
        assert!(DaemonConfig::from_toml_str_with_env(no_vault_pass, |_| None).is_err());

        // Enabled HomeKit without explicit setup_code must fail closed (no well-known default).
        let no_hk_code = "[homekit]\nenabled = true\n";
        assert!(DaemonConfig::from_toml_str_with_env(no_hk_code, |_| None).is_err());

        // Well-known trivial HomeKit code via env var must also be rejected.
        let trivial_hk = "[homekit]\nenabled = true\nsetup_code = \"${HK_CODE}\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(trivial_hk, |k| {
            (k == "HK_CODE").then(|| "031-45-154".to_string())
        })
        .is_err());

        // Enabled MQTT with password but no username must fail closed.
        let mqtt_no_user =
            "[mqtt]\nenabled = true\nhost = \"127.0.0.1\"\npassword = \"${TOTEM_ROOT_TOKEN}\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(mqtt_no_user, env_lookup).is_err());

        // Federation peer mount_prefix = "/" must be rejected.
        let root_peer = "[federation.hub]\nenabled = true\n[[federation.hub.peers]]\nprincipal = \"/principals/p1\"\nmount_prefix = \"/\"\n";
        assert!(DaemonConfig::from_toml_str_with_env(root_peer, |_| None).is_err());
    }

    #[test]
    fn accepts_env_placeholder_secrets() {
        let raw = "[daemon]\nroot_token = \"${TOTEM_ROOT_TOKEN}\"\n[vault]\npassphrase = \"${TOTEM_VAULT_PASSPHRASE}\"\n";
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
        assert!(matches!(err, ConfigError::MissingEnvVar(name) if name == "UNSET_ROOT_TOKEN"));
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let raw = r#"
[daemon]
root_token = "${TOTEM_ROOT_TOKEN}"
[vault]
passphrase = "${TOTEM_VAULT_PASSPHRASE}"
[ha_bridge]
token = "${TOTEM_ROOT_TOKEN}"
[hue]
application_key = "${TOTEM_ROOT_TOKEN}"
[mqtt]
password = "${TOTEM_ROOT_TOKEN}"
[homekit]
setup_code = "${TOTEM_ROOT_TOKEN}"
[federation.edge]
bearer_token = "${TOTEM_ROOT_TOKEN}"
"#;
        let config = DaemonConfig::from_toml_str_with_env(raw, env_lookup).expect("valid config");
        let rendered = format!("{config:?}");

        assert!(!rendered.contains("test-root-token"), "{rendered}");
        assert!(!rendered.contains("correct horse battery"), "{rendered}");
        assert!(rendered.contains(REDACTED), "{rendered}");
    }

    #[test]
    fn default_template_is_valid() {
        let template = DaemonConfig::default_template("var/totem");
        let config = DaemonConfig::from_toml_str_with_env(&template, env_lookup)
            .expect("template must parse and validate");
        assert_eq!(config.daemon.data_dir, PathBuf::from("var/totem"));
        assert_eq!(config.daemon.state_db, PathBuf::from("var/totem/state.db"));
        assert_eq!(config.daemon.root_token.as_deref(), Some("test-root-token"));
        assert!(config.vault.as_ref().is_some_and(|v| v.enabled));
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
    fn rejects_non_absolute_owned_prefix() {
        let raw = minimal_toml(
            "[mqtt]\nenabled = true\nhost = \"192.168.1.40\"\nport = 1883\nclient_id = \"totem\"\nusername = \"totem\"\npassword = \"${TOTEM_ROOT_TOKEN}\"\nowned_prefix = \"mqtt\"\n",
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
            "totem-config-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("totem.toml");
        std::fs::write(&path, "[daemon]\nbus_id = \"disk\"\n").expect("write config");

        let config = DaemonConfig::load(&path).expect("load config");
        assert_eq!(config.daemon.bus_id, "disk");

        std::fs::remove_dir_all(&dir).expect("clean temp dir");
    }

    #[test]
    fn load_missing_file_reports_io_error() {
        let path = PathBuf::from("this-file-does-not-exist/totem.toml");
        let err = DaemonConfig::load(&path).expect_err("missing file must fail");
        assert!(matches!(err, ConfigError::Io { .. }));
    }

    fn secret_env_lookup(name: &str) -> Option<String> {
        match name {
            "TOTEM_ROOT_TOKEN" => Some("test-root-token".to_string()),
            "TOTEM_HA_CODE" => Some("482-91-753".to_string()),
            "TOTEM_ESP_KEY" => Some("esphome-encryption-key".to_string()),
            "TOTEM_WEBHOOK_SECRET" => Some("webhook-hmac-secret".to_string()),
            _ => None,
        }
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
token = "${TOTEM_ROOT_TOKEN}"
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
            "[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"${TOTEM_ROOT_TOKEN}\"\n",
        ),
        (
            "lutron",
            "[lutron]\nenabled = true\nhost = \"192.0.2.12\"\n",
        ),
        ("insteon", "[insteon]\nenabled = true\n"),
        (
            "homekit",
            "[homekit]\nenabled = true\nsetup_code = \"${TOTEM_HA_CODE}\"\n",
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
            "[federation.edge]\nenabled = true\nhub_url = \"wss://192.0.2.40:8443/v1/federation\"\nbearer_token = \"${TOTEM_ROOT_TOKEN}\"\n",
        ),
    ];

    #[test]
    fn side_by_side_readonly_rejects_every_write_adapter() {
        for (section, body) in WRITE_ADAPTER_SECTIONS {
            // Control: the same section is accepted under the standard profile.
            let standard =
                format!("[daemon]\nbus_id = \"home\"\nsafety_profile = \"standard\"\n{body}");
            DaemonConfig::from_toml_str_with_env(&standard, secret_env_lookup)
                .unwrap_or_else(|err| panic!("[{section}] must be valid under standard: {err}"));

            let readonly = format!(
                "[daemon]\nbus_id = \"home\"\nsafety_profile = \"side_by_side_readonly\"\n{body}"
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
token = "${TOTEM_ROOT_TOKEN}"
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
topic = "totem-alerts"
"#;
        let config = DaemonConfig::from_toml_str_with_env(raw, secret_env_lookup)
            .expect("passive sections are allowed under side_by_side_readonly");
        assert_eq!(
            config.daemon.safety_profile,
            SafetyProfile::SideBySideReadonly
        );
        assert!(config.ha_bridge.as_ref().is_some_and(|b| b.read_only));
        assert!(config.setup.as_ref().is_some_and(|s| s.enabled));

        // The same passive set must still be refused when a single write Adapter
        // sneaks in next to it.
        let with_hue = format!(
            "{raw}\n[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"${{TOTEM_ROOT_TOKEN}}\"\n"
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
        let raw = minimal_toml("[ha_bridge]\ntoken = \"${TOTEM_ROOT_TOKEN}\"\n");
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
        let raw = "[presence.webhook_secrets]\nalex = \"${TOTEM_WEBHOOK_SECRET}\"\n";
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
setup_code = "${TOTEM_HA_CODE}"

[esphome]
enabled = true
host = "192.0.2.41"
encryption_key = "${TOTEM_ESP_KEY}"

[presence]
enabled = true
webhook_bind = "127.0.0.1:8799"

[presence.webhook_secrets]
alex = "${TOTEM_WEBHOOK_SECRET}"
"#;
        let config = DaemonConfig::from_toml_str_with_env(raw, secret_env_lookup)
            .expect("valid secret-bearing config");
        let rendered = format!("{config:?}");

        assert!(!rendered.contains("482-91-753"), "{rendered}");
        assert!(!rendered.contains("esphome-encryption-key"), "{rendered}");
        assert!(!rendered.contains("webhook-hmac-secret"), "{rendered}");
        assert!(rendered.contains(REDACTED), "{rendered}");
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
    fn homekit_controller_section_parses_and_validates() {
        let raw = minimal_toml(
            "[homekit_controller]\nenabled = true\ntarget = \"192.0.2.31:51827\"\nsetup_code = \"${TOTEM_HA_CODE}\"\n",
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
            "[homekit_controller]\nenabled = true\ntarget = \"192.0.2.31:51827\"\nsetup_code = \"${TOTEM_BAD_CODE}\"\n",
        );
        let err = DaemonConfig::from_toml_str_with_env(&raw, |name| {
            (name == "TOTEM_BAD_CODE").then(|| "031-45-154".to_string())
        })
        .expect_err("well-known setup code must be rejected");
        assert!(matches!(err, ConfigError::Validation(message) if message.contains("setup_code")));
    }

    #[test]
    fn esphome_section_parses_and_validates() {
        let raw = minimal_toml(
            "[esphome]\nenabled = true\nhost = \"192.0.2.41\"\nencryption_key = \"${TOTEM_ESP_KEY}\"\nexpected_node_name = \"totem-esphome\"\n",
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
[notify]
enabled = true
owned_prefix = "/notify"
default_channel = "alerts"
allowed_hosts = ["192.0.2.20"]

[[notify.channels]]
name = "alerts"
kind = "ntfy"
url = "https://192.0.2.20"
topic = "totem-alerts"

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
alex = "${TOTEM_WEBHOOK_SECRET}"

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
    fn energy_section_parses_and_validates() {
        let valid = minimal_toml(
            r#"
[energy]
enabled = true
owned_prefix = "/adapters/energy"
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
        assert_eq!(energy.bindings.len(), 2);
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

    /// Runs the real load pipeline (secret rejection, env expansion, typed
    /// deserialization, semantic validation) against an already-parsed tree.
    fn parse_value_with_env<F>(
        mut value: toml::Value,
        lookup: F,
    ) -> Result<DaemonConfig, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        reject_plaintext_secrets(&value)?;
        expand_value(&mut value, &lookup)?;
        let config: DaemonConfig = value.try_into()?;
        config.validate()?;
        Ok(config)
    }

    /// Environment fixture for every placeholder used by `totem.example.toml`.
    fn example_env(name: &str) -> Option<String> {
        let value = match name {
            "TOTEM_ROOT_TOKEN" => "example-root-token",
            "TOTEM_VAULT_KEY" => "example-vault-passphrase",
            "TOTEM_HA_TOKEN" => "example-ha-token",
            "TOTEM_HUE_APP_KEY" => "example-hue-app-key",
            "TOTEM_HOMEKIT_SETUP_CODE" => "482-91-753",
            "TOTEM_HOMEKIT_CONTROLLER_CODE" => "639-27-418",
            "TOTEM_MQTT_USERNAME" => "totem",
            "TOTEM_MQTT_PASSWORD" => "example-mqtt-password",
            "TOTEM_ESP_KEY" => "example-esphome-key",
            "TOTEM_ESPHOME_ENCRYPTION_KEY" => "example-esphome-key",
            "TOTEM_FEDERATION_TOKEN" => "example-federation-token",
            "TOTEM_NTFY_TOPIC" => "example-ntfy-topic",
            "TOTEM_WEBHOOK_SECRET" => "example-webhook-secret",
            "TOTEM_PRESENCE_WEBHOOK_SECRET" => "example-webhook-secret",
            _ => return None,
        };
        Some(value.to_string())
    }

    /// Sets `enabled = true` on a (possibly dotted) section of a parsed tree.
    fn enable_section(root: &mut toml::Value, section: &str) {
        let keys: Vec<&str> = section.split('.').collect();
        enable_section_in(root, &keys, section);
    }

    fn enable_section_in(value: &mut toml::Value, keys: &[&str], section: &str) {
        let table = value
            .as_table_mut()
            .unwrap_or_else(|| panic!("'{section}' is not a table"));
        let (key, rest) = keys
            .split_first()
            .unwrap_or_else(|| panic!("empty section name '{section}'"));
        let entry = table
            .get_mut(*key)
            .unwrap_or_else(|| panic!("missing section '{section}' in the example config"));
        if rest.is_empty() {
            entry
                .as_table_mut()
                .unwrap_or_else(|| panic!("'{section}' is not a table"))
                .insert("enabled".to_string(), toml::Value::Boolean(true));
        } else {
            enable_section_in(entry, rest, section);
        }
    }

    fn example_config() -> toml::Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../totem.example.toml");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        toml::from_str(&raw).expect("totem.example.toml is valid TOML")
    }

    #[test]
    fn example_config_validates_as_shipped() {
        let config = parse_value_with_env(example_config(), example_env)
            .expect("totem.example.toml must parse and validate as shipped");
        assert!(config.vault.as_ref().is_some_and(|v| v.enabled));
        // [setup] is the documented opt-in onboarding path in the example file.
        assert!(config.setup.as_ref().is_some_and(|s| s.enabled));
    }

    #[test]
    fn example_config_each_optional_section_validates_when_enabled() {
        let template = example_config();
        for section in [
            "vault",
            "recorder",
            "clock",
            "sun",
            "flows",
            "ha_bridge",
            "hue",
            "lutron",
            "insteon",
            "homekit",
            "mqtt",
            "aladdin",
            "discovery",
            "federation.hub",
            "federation.edge",
            "setup",
            "homekit_controller",
            "esphome",
            "zwave",
            "matter",
            "notify",
            "presence",
            "energy",
        ] {
            let mut value = template.clone();
            enable_section(&mut value, section);
            parse_value_with_env(value, example_env).unwrap_or_else(|err| {
                panic!("enabling [{section}] from totem.example.toml must validate: {err}")
            });
        }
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
}
