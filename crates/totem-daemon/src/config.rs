//! Declarative configuration for the Totem daemon.
//!
//! Configuration is TOML. Secrets are **never** stored as plaintext literals in
//! the file: every secret-bearing field must either be an `${ENV_VAR}`
//! placeholder (expanded from the process environment) or an opaque
//! `secret://` Vault reference. A configuration that hard-codes a token,
//! passphrase or key is rejected before it is deserialized.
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
];

const REDACTED: &str = "[REDACTED]";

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
# Every secret field requires an ${{ENV_VAR}} placeholder. Literal secrets are
# rejected at startup.

[daemon]
bus_id = "home"
bind_addr = "127.0.0.1:{DEFAULT_BIND_PORT}"
data_dir = "{data_dir}"
state_db = "{data_dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "info"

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
                    && mqtt
                        .username
                        .as_deref()
                        .is_none_or(|u| u.trim().is_empty())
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

        Ok(())
    }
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
}

impl Default for HaBridgeSection {
    fn default() -> Self {
        Self {
            enabled: false,
            ws_url: String::new(),
            token: String::new(),
            owned_prefix: "/ha".to_string(),
            allowed_cidrs: Vec::new(),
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
    /// Optional mapping from Insteon hex address (`"4e.ca.57"`) to an explicit room/name Path.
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

/// Aladdin garage-door Adapter settings.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct AladdinSection {
    /// Whether the Adapter is started.
    pub enabled: bool,
    /// Local API base URL of the bridge.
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
        let mqtt_no_user = "[mqtt]\nenabled = true\nhost = \"127.0.0.1\"\npassword = \"${TOTEM_ROOT_TOKEN}\"\n";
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
}
