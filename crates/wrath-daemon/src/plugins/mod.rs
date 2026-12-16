//! Embedded integrations and local overrides in `<data_dir>/plugins/<id>/`.
//! Both use the same manifest, sandbox, managed settings and vault.

pub mod bundled;
mod digest;
mod discovery;
mod fixed_replies;
pub(crate) mod legacy;
pub(crate) mod local;
pub mod manage;
pub mod schemas;

/// The plugin host, for the `wrath plugins` command: the same loader, replay and lint.
pub use wrath_plugin_host as host;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::catalog::picker_name;
pub use crate::driver::ValidatedSettings as PluginSettings;
use crate::driver::{DriverContext, DriverSettings, IntegrationDriver, IntegrationSpec};
use crate::secret_uses::{SavedAs, SecretUse};
use async_trait::async_trait;
use serde_json::{Map, Value};
use tokio::sync::watch;
use wrath_adapter_vault::{EgressBroker, OAuthCredential, VaultStore};
use wrath_core::Adapter;
use wrath_plugin_host::engine::{PluginAdapter, Target};
use wrath_plugin_host::manifest::{
    Derived, FieldKind as PluginFieldKind, FieldSpec, OAuthPlan, Transport, OAUTH_ACCESS,
};
use wrath_plugin_host::package::{load_plugin, LoadedPlugin};
use wrath_plugin_host::tcp::{TcpLanBroker, TcpLanPolicy};
use wrath_plugin_host::transport::HostTransport;
use wrath_plugin_host::udp::{UdpLanBroker, UdpLanPolicy};
use wrath_plugin_host::{FileKv, PsychoScriptCodec, ScriptAdapter, ScriptPackage};
use wrath_protocol::{
    AddMethod, CatalogEntry, CatalogState, FieldKind, FormField, IntegrationConnection,
    SelectOption,
};

/// The folder under the data folder that holds one folder per installed plugin.
pub const PLUGINS_DIR: &str = "plugins";
/// Settings written by older hubs.
pub const SETTINGS_DIR: &str = "plugin-settings";
/// Where each plugin's private store is kept, by id.
pub const STATE_DIR: &str = "plugin-state";
/// The most devices a plugin's form lists.
pub const MAX_ITEMS: usize = 32;

/// Names a plugin can never take: the hub's own paths and principals.
const RESERVED: &[&str] = &[
    "adapters",
    "approvals",
    "bus",
    "home",
    "hub",
    "integrations",
    "principals",
    "plugins",
    "rooms",
    "system",
    "wrath",
];

/// A test rig's network: the private ranges (loopback included) a plugin may reach, the
/// address its datagrams leave from and the one a discovery broadcast goes to. Nothing in a
/// real hub sets it.
#[derive(Debug, Clone)]
pub struct PluginNetwork {
    pub lan_ranges: Vec<String>,
    pub bind: Ipv4Addr,
    pub broadcast: Ipv4Addr,
}

/// One plugin the hub loaded.
pub struct Installed {
    pub derived: Derived,
    program: Program,
}

enum Program {
    Legacy(Arc<PsychoScriptCodec>),
    Script(Box<ScriptPackage>),
}

// One outcome per id, so a loaded plugin can never also be refused.
#[derive(Clone, Default)]
struct PluginSnapshot {
    entries: BTreeMap<String, Result<Arc<Installed>, String>>,
    builtins: BTreeSet<&'static str>,
}

/// Every plugin the hub knows.
pub struct Plugins {
    data_dir: PathBuf,
    network: Option<PluginNetwork>,
    bundled: BTreeMap<&'static str, Arc<Installed>>,
    snapshot: watch::Sender<Arc<PluginSnapshot>>,
}

/// Why a plugin cannot take `id`, given whether a built-in integration of that id is set up.
pub fn id_problem(id: &str, built_in_set_up: bool) -> Option<String> {
    if RESERVED.contains(&id) {
        return Some(format!(
            "'{id}' is a name the hub keeps for itself; give the plugin another id"
        ));
    }
    if crate::integrations::static_id(id).is_some() {
        let device_integration = crate::catalog::spec(id).is_some_and(|spec| spec.addable());
        if !device_integration {
            return Some(format!(
                "'{id}' is a part of the hub; give the plugin another id"
            ));
        }
        if built_in_set_up {
            return Some(format!(
                "the built-in {} integration is set up on this hub; remove it before using the plugin '{id}'",
                crate::integrations::display_name(id)
            ));
        }
    }
    None
}

fn ranges(network: Option<&PluginNetwork>) -> Option<Vec<&str>> {
    network.map(|n| n.lan_ranges.iter().map(String::as_str).collect())
}

impl Plugins {
    /// The plugins in `<data_dir>/plugins`, none loaded yet.
    pub fn new(data_dir: &Path, network: Option<PluginNetwork>) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            bundled: bundled::catalog(ranges(network.as_ref()).as_deref()),
            network,
            snapshot: watch::Sender::new(Arc::default()),
        }
    }

    pub(crate) fn configured(
        config: &crate::config::DaemonConfig,
        network: Option<PluginNetwork>,
    ) -> Self {
        let mut plugins = Self::new(&config.daemon.data_dir, network);
        if plugins.network.is_none() {
            let ranges = crate::admin::local_cidrs(config);
            for (id, plugin) in &mut plugins.bundled {
                if local::supported(id) {
                    Arc::get_mut(plugin)
                        .expect("unshared bundle")
                        .derived
                        .lan_cidrs
                        .clone_from(&ranges);
                }
            }
        }
        plugins
    }

    /// The folder plugins are installed in.
    pub fn folder(&self) -> PathBuf {
        self.data_dir.join(PLUGINS_DIR)
    }

    /// The test rig's network, if any.
    pub fn network(&self) -> Option<&PluginNetwork> {
        self.network.as_ref()
    }

    /// Loads every plugin folder not loaded yet. `set_up` says whether the built-in integration
    /// of an id is set up. A loaded plugin stays as it was until the hub restarts.
    pub fn scan(&self, set_up: &dyn Fn(&str) -> bool) {
        let folder = self.folder();
        match std::fs::symlink_metadata(&folder) {
            Ok(meta) if meta.file_type().is_symlink() => {
                tracing::warn!(
                    path = %folder.display(),
                    "The plugins folder is a symbolic link; no plugins were loaded"
                );
                return;
            }
            Ok(meta) if !meta.is_dir() => {
                tracing::warn!(
                    path = %folder.display(),
                    "The plugins path is not a folder; no plugins were loaded"
                );
                return;
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.check_missing_saved();
                return;
            }
            Err(err) => {
                tracing::warn!(
                    path = %folder.display(),
                    error = %err,
                    "The plugins folder could not be read; no plugins were loaded"
                );
                return;
            }
        }
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort();
        for name in names {
            if matches!(self.snapshot.borrow().entries.get(&name), Some(Ok(_))) {
                continue;
            }
            if let Err(sentence) = self.load_one(&name, set_up) {
                if self.refuse(&name, &sentence) {
                    tracing::warn!("The plugin in plugins/{name} was not loaded: {sentence}");
                }
            }
        }
        self.check_missing_saved();
    }

    /// Includes pre-upgrade settings, even before the hub has started.
    pub fn saved_ids(&self) -> Vec<String> {
        crate::managed::saved_driver_ids(&self.data_dir)
    }

    fn check_missing_saved(&self) {
        let folder = self.folder();
        for id in self.saved_ids() {
            if self.get(&id).is_some() || std::fs::symlink_metadata(folder.join(&id)).is_ok() {
                continue;
            }
            let sentence = format!("added, but its plugin folder is missing: install {id} again");
            if self.refuse(&id, &sentence) {
                tracing::warn!(
                    plugin = %id,
                    "the saved plugin {id} was not loaded because its folder is missing"
                );
            }
        }
    }

    fn refuse(&self, id: &str, reason: &str) -> bool {
        self.snapshot.send_if_modified(|plugins| {
            match plugins.entries.get(id) {
                Some(Ok(_)) => return false, // Another scan finished first.
                Some(Err(known)) if known == reason => return false,
                _ => {}
            }
            Arc::make_mut(plugins)
                .entries
                .insert(id.to_owned(), Err(reason.to_owned()));
            true
        })
    }

    // A scan may have started with an older admin snapshot. Claim the id under
    // the same publication boundary as load_one, through removal or rollback.
    pub(crate) fn claim_builtin(&self, id: &'static str) -> bool {
        self.snapshot.send_if_modified(|plugins| {
            !matches!(plugins.entries.get(id), Some(Ok(_)))
                && Arc::make_mut(plugins).builtins.insert(id)
        })
    }

    pub(crate) fn release_builtin(&self, id: &str) {
        self.snapshot
            .send_if_modified(|plugins| Arc::make_mut(plugins).builtins.remove(id));
    }

    fn read_one(
        &self,
        dir: &Path,
        name: &str,
        set_up: &dyn Fn(&str) -> bool,
    ) -> Result<LoadedPlugin, String> {
        let ranges = ranges(self.network());
        let loaded = load_plugin(dir, ranges.as_deref()).map_err(|e| e.to_string())?;
        let id = &loaded.derived.id;
        if id != name {
            return Err(format!("the folder '{name}' holds the plugin '{id}'; a plugin's folder is named after its id"));
        }
        if let Some(problem) = id_problem(id, set_up(id)) {
            return Err(problem);
        }
        Ok(loaded)
    }

    fn load_one(&self, name: &str, set_up: &dyn Fn(&str) -> bool) -> Result<(), String> {
        let dir = self.folder().join(name);
        let loaded = self.read_one(&dir, name, set_up)?;
        self.publish(name, || {
            Arc::new(Installed {
                derived: loaded.derived,
                program: Program::Legacy(loaded.codec),
            })
        });
        Ok(())
    }

    fn publish(&self, name: &str, plugin: impl FnOnce() -> Arc<Installed>) {
        if self.snapshot.send_if_modified(|plugins| {
            if plugins.builtins.contains(name) || matches!(plugins.entries.get(name), Some(Ok(_))) {
                return false;
            }
            Arc::make_mut(plugins)
                .entries
                .insert(name.to_owned(), Ok(plugin()));
            true
        }) {
            tracing::info!(plugin = %name, "loaded the plugin");
        }
    }

    /// The plugin `id`, when it is loaded.
    pub fn get(&self, id: &str) -> Option<Arc<Installed>> {
        if self.snapshot.borrow().builtins.contains(id) && local::supported(id) {
            return self.bundled.get(id).cloned();
        }
        if let Some(local) = self.snapshot.borrow().entries.get(id) {
            return local.as_ref().ok().cloned();
        }
        let bundled = self.bundled.get(id)?;
        let folder = self.folder();
        match std::fs::symlink_metadata(&folder) {
            Ok(meta) if meta.is_dir() => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Some(bundled.clone()),
            _ => return None,
        }
        match std::fs::symlink_metadata(folder.join(id)) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(bundled.clone()),
            _ => None,
        }
    }

    // Only embedded code may claim a pre-migration channel path.
    pub(crate) fn channel_settings(
        &self,
        id: &str,
        config: &crate::config::DaemonConfig,
    ) -> Option<DriverSettings> {
        if matches!(
            id,
            "shelly"
                | "kasa"
                | "meross"
                | "sonoff"
                | "wled"
                | "lifx"
                | "tuya"
                | "hvac"
                | "solar"
                | "irrigation"
                | "vacuum"
        ) && matches!(self.get(id)?.program, Program::Script(_))
        {
            return config.integrations.get(id).cloned();
        }
        None
    }

    pub(crate) fn has_local_packages(&self) -> bool {
        self.snapshot.borrow().entries.values().any(Result::is_ok)
    }

    /// Every loaded plugin, by id.
    pub fn all(&self) -> Vec<Arc<Installed>> {
        let plugins = self.snapshot.borrow().clone();
        let mut all: Vec<_> = plugins
            .entries
            .values()
            .filter_map(|p| p.as_ref().ok())
            .cloned()
            .collect();
        all.extend(
            self.bundled
                .keys()
                .filter(|id| !plugins.entries.contains_key(**id))
                .filter_map(|id| self.get(id)),
        );
        all.sort_by(|a, b| a.id().cmp(b.id()));
        all
    }

    /// The folders that were not loaded, with why.
    pub fn refused(&self) -> BTreeMap<String, String> {
        let plugins = self.snapshot.borrow().clone();
        plugins
            .entries
            .iter()
            .filter_map(|(id, p)| p.as_ref().err().map(|reason| (id.clone(), reason.clone())))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// The catalog entry and its form
// ---------------------------------------------------------------------------------------------

fn field_kind(kind: PluginFieldKind) -> FieldKind {
    match kind {
        PluginFieldKind::Text => FieldKind::Text,
        PluginFieldKind::Secret => FieldKind::Secret,
        PluginFieldKind::Host => FieldKind::Host,
        PluginFieldKind::Number => FieldKind::Number,
        PluginFieldKind::Toggle => FieldKind::Toggle,
        PluginFieldKind::Select => FieldKind::Select,
        PluginFieldKind::Group => FieldKind::Group,
    }
}

/// The app's form field for one derived field: the generic form renders it as it is. A secret
/// that crosses the network unencrypted says so first in its help.
pub fn form_field(spec: &FieldSpec) -> FormField {
    let group = spec.kind == PluginFieldKind::Group;
    let help = match (&spec.cleartext_warning, &spec.help) {
        (Some(warning), Some(help)) => format!("{warning}. {help}"),
        (Some(warning), None) => format!("{warning}."),
        (None, Some(help)) => help.clone(),
        (None, None) => String::new(),
    };
    FormField {
        key: spec.key.clone(),
        label: spec.label.clone(),
        kind: field_kind(spec.kind),
        required: spec.required,
        help,
        default: None,
        options: (spec.kind == PluginFieldKind::Select).then(|| {
            spec.options
                .iter()
                .map(|o| SelectOption {
                    value: o.clone(),
                    label: o.clone(),
                })
                .collect()
        }),
        fields: group.then(|| spec.items.iter().map(form_field).collect()),
        max_items: group.then_some(MAX_ITEMS as u32),
        add_label: group.then(|| crate::catalog::ADD_ANOTHER_LABEL.to_string()),
        only_when: None,
    }
}

fn manifest_entry(derived: &Derived) -> CatalogEntry {
    CatalogEntry {
        id: derived.id.clone(),
        name: picker_name(&derived.id, &derived.name).to_owned(),
        category: derived.category.clone(),
        summary: derived.summary.clone(),
        connection: match derived.connection() {
            wrath_plugin_host::manifest::Connection::Local => IntegrationConnection::Local,
            wrath_plugin_host::manifest::Connection::Cloud => IntegrationConnection::Cloud,
        },
        add: AddMethod::Form,
        state: CatalogState::NotAdded,
        allowed: true,
        blocked_reason: None,
        fields: digest::fields(derived),
        steps: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------------
// Checking a form
// ---------------------------------------------------------------------------------------------

/// A form that passed: the values kept beside the settings, and the secrets to seal.
#[derive(Debug, Default)]
pub struct Checked {
    pub values: Map<String, Value>,
    pub secrets: BTreeMap<String, String>,
}

/// A refused form: the field and one plain sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormProblem {
    pub field: String,
    pub message: String,
}

fn problem<T>(field: &str, message: impl Into<String>) -> Result<T, FormProblem> {
    Err(FormProblem {
        field: field.to_string(),
        message: message.into(),
    })
}

fn check_value(
    derived: &Derived,
    spec: &FieldSpec,
    key: &str,
    value: &Value,
) -> Result<Option<Value>, FormProblem> {
    let label = &spec.label;
    match spec.kind {
        PluginFieldKind::Text => {
            let Some(text) = value.as_str() else {
                return problem(key, format!("{label} is text."));
            };
            let text = text.trim();
            let max = if derived.id == "tuya" && spec.key == "dp_map" {
                32768
            } else if derived.id == "media" && spec.key == "initial_players" {
                64 * 65
            } else {
                256
            };
            if text.chars().count() > max {
                return problem(key, format!("{label} is at most {max} characters."));
            }
            Ok((!text.is_empty()).then(|| Value::from(text)))
        }
        PluginFieldKind::Host => {
            let Some(text) = value.as_str() else {
                return problem(key, format!("{label} is an address."));
            };
            let text = text.trim();
            if text.is_empty() {
                return Ok(None);
            }
            let local = text
                .parse::<Ipv4Addr>()
                .is_ok_and(|ip| wrath_core::ipv4_in_cidrs(ip, &derived.lan_cidrs));
            let named =
                matches!(derived.id.as_str(), "calendar" | "media") && bundled::dns_name(text);
            if !local && !named {
                return problem(
                    key,
                    format!(
                        "{label} must be an address on your own network, such as 192.168.1.20."
                    ),
                );
            }
            Ok(Some(Value::from(text)))
        }
        PluginFieldKind::Number => match value.as_f64() {
            Some(n)
                if matches!(
                    derived.id.as_str(),
                    "tv" | "calendar"
                        | "sonos"
                        | "unifi"
                        | "bambu"
                        | "ev"
                        | "frigate"
                        | "media"
                        | "tuya"
                        | "vacuum"
                        | "hvac"
                        | "irrigation"
                        | "solar"
                ) =>
            {
                if n.fract() != 0. || !(0.0..=65535.0).contains(&n) {
                    return problem(
                        key,
                        format!("{label} must be a whole number from 0 to 65535."),
                    );
                }
                Ok(Some(Value::from(n as u64)))
            }
            Some(n) if n.is_finite() => Ok(Some(value.clone())),
            _ => problem(key, format!("{label} is a number.")),
        },
        PluginFieldKind::Toggle => match value {
            Value::Bool(_) => Ok(Some(value.clone())),
            _ => problem(key, format!("{label} is on or off.")),
        },
        PluginFieldKind::Select => match value.as_str() {
            Some(choice) if spec.options.iter().any(|o| o == choice) => Ok(Some(value.clone())),
            _ => problem(key, format!("Choose one of {}.", spec.options.join(", "))),
        },
        PluginFieldKind::Group => {
            let Some(items) = value.as_array() else {
                return problem(key, format!("{label} is a list."));
            };
            if items.len() > MAX_ITEMS {
                return problem(key, format!("{label} lists at most {MAX_ITEMS}."));
            }
            let mut out = Vec::new();
            for item in items {
                let Some(item) = item.as_object() else {
                    return problem(key, format!("Each of {label} is a set of fields."));
                };
                let mut kept = Map::new();
                for (sub_key, sub_value) in item {
                    let sub_path = format!("{key}.{sub_key}");
                    let Some(sub) = spec.items.iter().find(|s| &s.key == sub_key) else {
                        return problem(
                            &sub_path,
                            format!("{sub_key} is not one of the fields of {label}."),
                        );
                    };
                    if let Some(v) = check_value(derived, sub, &sub_path, sub_value)? {
                        kept.insert(sub_key.clone(), v);
                    }
                }
                for sub in spec.items.iter().filter(|s| s.required) {
                    if !kept.contains_key(&sub.key) {
                        return problem(
                            &format!("{key}.{}", sub.key),
                            format!("Each of {label} needs {}.", sub.label),
                        );
                    }
                }
                out.push(Value::Object(kept));
            }
            Ok((!out.is_empty()).then_some(Value::Array(out)))
        }
        PluginFieldKind::Secret => {
            let Some(text) = value.as_str() else {
                return problem(key, format!("{label} is text."));
            };
            if text.len() > 4096 {
                return problem(key, format!("{label} is at most 4096 bytes."));
            }
            Ok((!text.is_empty()).then(|| Value::from(text)))
        }
    }
}

/// Checks `submitted` against the plugin's derived form, on top of `saved` values and the
/// secrets already sealed (`sealed`).
pub fn check_form(
    derived: &Derived,
    submitted: &Map<String, Value>,
    saved: &Map<String, Value>,
    sealed: &BTreeSet<String>,
) -> Result<Checked, FormProblem> {
    let mut checked = Checked {
        values: saved.clone(),
        secrets: BTreeMap::new(),
    };
    let mut grouped;
    let submitted = if digest::grouped(derived) {
        grouped = submitted.clone();
        digest::extract(derived, &mut grouped, &mut checked)?;
        &grouped
    } else {
        submitted
    };
    for (key, value) in submitted {
        let Some(spec) = derived.fields.iter().find(|f| &f.key == key) else {
            return problem(key, format!("{key} is not a setting of {}.", derived.name));
        };
        let value = check_value(derived, spec, key, value)?;
        match (spec.kind, value) {
            (PluginFieldKind::Secret, Some(Value::String(secret))) => {
                checked.secrets.insert(key.clone(), secret);
            }
            (PluginFieldKind::Secret, _) => {}
            (_, Some(value)) => {
                checked.values.insert(key.clone(), value);
            }
            (_, None) => {
                checked.values.remove(key);
            }
        }
    }
    for spec in derived.fields.iter().filter(|f| f.required) {
        let present = match spec.kind {
            PluginFieldKind::Secret if digest::grouped(derived) => {
                digest::keys(derived, &checked.values)
                    .all(|key| checked.secrets.contains_key(&key) || sealed.contains(&key))
            }
            PluginFieldKind::Secret => {
                checked.secrets.contains_key(&spec.key) || sealed.contains(&spec.key)
            }
            _ => checked.values.contains_key(&spec.key),
        };
        if !present {
            return problem(&spec.key, format!("{} needs {}.", derived.name, spec.label));
        }
    }
    digest::check_service(derived, &mut checked, saved, sealed)?;
    if local::supported(&derived.id) {
        local::check(&derived.id, &checked, sealed)?;
    }
    digest::check_devices(derived, &checked, sealed)?;
    if derived.id == "kasa"
        && checked.values.get("tcp") == Some(&Value::Bool(true))
        && !checked.values.contains_key("devices")
    {
        return problem("devices", "Enter a device address to use TCP.");
    }
    if digest::grouped(derived)
        && sealed
            .iter()
            .any(|key| digest::host(&checked.values, key).is_none())
    {
        return problem(
            "devices",
            "Forget the saved credential before removing or renaming this device.",
        );
    }
    Ok(checked)
}

/// The addresses a secret may be sent to: the declared API hosts or the addresses entered on the form.
pub fn secret_hosts(derived: &Derived, values: &Map<String, Value>) -> Vec<String> {
    if matches!(derived.id.as_str(), "media" | "calendar" | "unifi") {
        return values
            .get("host")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .into_iter()
            .collect();
    }
    match &derived.transport {
        Transport::CloudHttp { host, .. } => derived
            .capabilities
            .iter()
            .find_map(|cap| match cap {
                wrath_core::SandboxCapability::Egress(wrath_core::EgressRule::HostPattern {
                    hosts,
                }) => Some(hosts.clone()),
                _ => None,
            })
            .unwrap_or_else(|| vec![host.clone()]),
        _ => Target::from_settings(derived, &Value::Object(values.clone()))
            .into_iter()
            .map(|t| t.host)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// Running a plugin
// ---------------------------------------------------------------------------------------------

/// A replacement manifest cannot move previously sealed inputs to another service.
fn same_service(
    installed: &Installed,
    plan: &OAuthPlan,
    credential: &OAuthCredential,
    hosts: &[String],
) -> bool {
    // The original Tesla bundle only supported North America. Keep its vault
    // restriction until settings are saved, and never extend this to local overrides.
    const TESLA_NA: &str = "fleet-api.prd.na.vn.cloud.tesla.com";
    let legacy_tesla = matches!(installed.program, Program::Script(_))
        && installed.id() == "tesla"
        && credential.allowed_hosts == [TESLA_NA]
        && hosts.iter().any(|host| host == TESLA_NA);
    (credential.allowed_hosts == hosts || legacy_tesla)
        && credential.token_url == plan.token_url
        && credential.token_auth == plan.token_auth
        && credential
            .pkce_bootstrap
            .as_ref()
            .map(|p| (&p.auth_code_url, &p.redirect_uri))
            == plan
                .bootstrap
                .as_ref()
                .map(|p| (&p.auth_code_url, &p.redirect_uri))
}

pub(crate) fn state_file(data_dir: &Path, id: &str) -> PathBuf {
    data_dir.join(STATE_DIR).join(format!("{id}.json"))
}

impl Installed {
    pub fn validate(&self, settings: &DriverSettings) -> Result<PluginSettings, String> {
        if legacy::unsupported_service(self.id(), &settings.fields) {
            return Err(format!("{} includes a service that the bundled integration cannot connect to. Review its settings.", self.derived.name));
        }
        let mut fields = settings.fields.clone();
        let local = local::supported(self.id()) && matches!(self.program, Program::Script(_));
        if local {
            if let Some(raw) = fields.get("legacy") {
                return local::from_legacy(self.id(), raw, settings.enabled);
            }
        }
        let mut policy = Map::new();
        if local {
            for key in ["pins", "allowed_cidrs"] {
                if let Some(value) = fields.remove(key) {
                    policy.insert(key.into(), value);
                }
            }
        }
        if let Some(value) = fields.remove("field-enabled") {
            fields.insert("enabled".into(), value);
        }
        let mut secrets = BTreeSet::new();
        let mut legacy_names = BTreeMap::new();
        let keys = if digest::grouped(&self.derived) {
            digest::keys(&self.derived, &fields).collect()
        } else {
            self.derived.secret_fields.clone()
        };
        for key in &keys {
            if let Some(value) = fields.remove(key) {
                let name = if local {
                    local::vault_name(self.id(), key)
                } else {
                    key.clone()
                };
                let handle = format!("secret://{name}");
                if value != handle {
                    if matches!(self.id(), "tv" | "notify" | "calendar" | "media") {
                        if let Some(name) = value
                            .as_str()
                            .and_then(|v| v.strip_prefix("secret://"))
                            .filter(|name| wrath_adapter_vault::is_valid_secret_name(name))
                        {
                            legacy_names.insert(key.clone(), name.to_owned());
                            secrets.insert(key.clone());
                            continue;
                        }
                    }
                    return Err(format!(
                        "Use {handle} for {key} and save the secret in the vault."
                    ));
                }
                secrets.insert(key.clone());
            }
        }
        let checked = check_form(&self.derived, &fields, &policy, &secrets)
            .map_err(|problem| problem.message)?;
        if !checked.secrets.is_empty() {
            return Err("Save device passwords in the vault from Settings > Integrations.".into());
        }
        Ok(PluginSettings {
            enabled: settings.enabled,
            values: checked.values,
            secrets: secrets.into_iter().collect(),
            legacy_names,
        })
    }
}

#[async_trait]
impl IntegrationDriver for Installed {
    type Spec = IntegrationSpec;
    type Settings = PluginSettings;
    type StartSettings<'a> = PluginSettings;
    type Context<'a> = DriverContext<'a>;
    type StartResult = Result<Vec<Arc<dyn Adapter>>, String>;

    fn id(&self) -> &str {
        &self.derived.id
    }

    fn spec(&self) -> IntegrationSpec {
        IntegrationSpec {
            entry: manifest_entry(&self.derived),
            controls_devices: self.derived.controls_devices,
            mdns: self.derived.discovery.mdns.clone(),
            ssdp_st: self.derived.discovery.ssdp_st.clone(),
        }
    }

    fn secret_uses(&self, settings: &PluginSettings) -> Vec<SecretUse> {
        let hosts = secret_hosts(&self.derived, &settings.values);
        let oauth = self.derived.http.oauth.as_ref();
        let mut keys: Vec<&str> = settings
            .secrets
            .iter()
            .filter(|key| !oauth.is_some_and(|plan| plan.uses_secret(key)))
            .map(String::as_str)
            .collect();
        if oauth.is_some() {
            keys.push(OAUTH_ACCESS);
        }
        keys.into_iter()
            .map(|key| SecretUse {
                section: self.id().to_owned(),
                setting: key.to_string(),
                owner: local::owner(self.id(), settings, key),
                name: settings
                    .legacy_names
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| local::vault_name(self.id(), key)),
                handle: format!(
                    "secret://{}",
                    settings
                        .legacy_names
                        .get(key)
                        .cloned()
                        .unwrap_or_else(|| local::vault_name(self.id(), key))
                ),
                host: if digest::grouped(&self.derived) {
                    digest::host(&settings.values, key)
                } else {
                    hosts.first().cloned()
                },
                saved_as: if key == OAUTH_ACCESS {
                    SavedAs::OAuth
                } else {
                    SavedAs::Secret
                },
            })
            .collect()
    }

    fn backup_files(&self, config: &crate::config::DaemonConfig) -> Vec<(String, PathBuf)> {
        let data_dir = &config.daemon.data_dir;
        let id = self.id();
        let mut files = Vec::new();
        let state = state_file(data_dir, id);
        if state.is_file() {
            files.push((format!("plugin-state-{id}.json"), state));
        }
        let dir = data_dir.join(PLUGINS_DIR).join(id);
        if dir.is_dir() {
            for name in [host::package::MANIFEST_FILE, host::package::CODEC_FILE] {
                files.push((format!("plugin-{id}-{name}"), dir.join(name)));
            }
        }
        files
    }

    async fn start(
        &self,
        ctx: DriverContext<'_>,
        settings: Self::StartSettings<'_>,
    ) -> Result<Vec<Arc<dyn Adapter>>, String> {
        let derived = &self.derived;
        let vault = ctx.vault;
        if !settings.secrets.is_empty() && vault.is_none() {
            return Err(format!("{} keeps a secret, and the hub's vault is turned off; turn on [vault] in wrath.toml", derived.name));
        }
        if let Program::Script(script) = &self.program {
            if local::supported(self.id()) {
                return local::start(script, &settings, vault, ctx.ready, &self.derived.lan_cidrs);
            }
        }
        if digest::grouped(derived)
            || (derived.id == "vacuum" && matches!(self.program, Program::Script(_)))
        {
            let Program::Script(script) = &self.program else {
                return Err("Device passwords require the bundled integration.".into());
            };
            return Ok(vec![
                digest::adapter(script, &settings, vault, ctx.mqtt).await?,
            ]);
        }
        let scoped;
        let vault = if matches!(self.id(), "calendar" | "media") && !settings.secrets.is_empty() {
            scoped = Arc::new(VaultStore::in_memory());
            let host = settings.values["host"]
                .as_str()
                .ok_or("Enter a server address.")?;
            let mut entry = vault
                .ok_or("Turn on the vault.")?
                .get(&derived.principal(), settings.secret_name("token"))
                .map_err(|e| e.to_string())?
                .ok_or("Secret not found in vault")?;
            if !entry.metadata.allows_host(host)
                || entry.metadata.kind != wrath_adapter_vault::SecretKind::StaticToken
            {
                return Err("Save the access token again for this server.".into());
            }
            entry.metadata.secret_name = "token".into();
            entry.metadata.allowed_hosts = vec![host.to_owned()];
            scoped.put(entry).map_err(|e| e.to_string())?;
            Some(&scoped)
        } else {
            vault
        };
        let broker = Arc::new(match vault {
            Some(store) => EgressBroker::with_http_oauth(Arc::clone(store)),
            None => EgressBroker::new(Arc::new(VaultStore::in_memory())),
        });
        for key in &settings.secrets {
            if derived
                .http
                .oauth
                .as_ref()
                .is_some_and(|plan| plan.uses_secret(key))
            {
                continue;
            }
            let store =
                vault.ok_or_else(|| "Turn on the vault to use saved secrets.".to_string())?;
            if store
                .get(&derived.principal(), key)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                return Err(format!("Save {key} in the vault for {}.", derived.name));
            }
        }
        if let Some(plan) = &derived.http.oauth {
            let hosts = secret_hosts(derived, &settings.values);
            let saved = broker
                .oauth()
                .load_persisted_bundle(&derived.principal(), OAUTH_ACCESS)
                .map_err(|e| e.to_string())?;
            if saved.is_none_or(|cred| !same_service(self, plan, &cred, &hosts)) {
                return Err(format!(
                    "Sign in to {} again from its settings.",
                    derived.name
                ));
            }
        }

        let store = Arc::new(FileKv::new(state_file(ctx.data_dir, self.id())));
        let values = Value::Object(settings.values);
        let codec = match &self.program {
            Program::Script(script) => {
                let package = if self.id() == "kasa" && values["tcp"] == true {
                    bundled::kasa_tcp(ranges(ctx.network).as_deref())?
                } else if matches!(self.id(), "media" | "calendar") {
                    bundled::instance(script, &values, !settings.secrets.is_empty())?
                } else {
                    (**script).clone()
                };
                let mut adapter = ScriptAdapter::new(package, broker, store, values);
                if let Some(network) = ctx.network {
                    adapter = adapter.with_udp_network(network.bind, network.broadcast);
                }
                if self.id() == "govee" && ctx.network.is_none() {
                    return Ok(vec![Arc::new(fixed_replies::FixedReplies(
                        adapter.with_udp_network(Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST),
                    ))]);
                }
                return Ok(vec![Arc::new(adapter)]);
            }
            Program::Legacy(codec) => codec.clone(),
        };
        let targets = Target::from_settings(derived, &values);
        let transport = if derived.tcp.is_some() {
            let policy = TcpLanPolicy::from_derived(derived).map_err(|e| e.to_string())?;
            HostTransport::tcp(Arc::new(TcpLanBroker::new(policy)))
        } else {
            match &derived.transport {
                Transport::Udp { .. } => {
                    let policy = UdpLanPolicy::from_capabilities(&derived.capabilities)
                        .map_err(|e| e.to_string())?;
                    let bind = ctx.network.map_or(Ipv4Addr::UNSPECIFIED, |n| n.bind);
                    let mut broker = UdpLanBroker::bind_on(policy, bind)
                        .await
                        .map_err(|e| e.to_string())?;
                    if let Some(network) = ctx.network {
                        broker = broker
                            .with_broadcast_address(network.broadcast)
                            .map_err(|e| e.to_string())?;
                    }
                    HostTransport::udp(Arc::new(broker))
                }
                Transport::LanHttp { .. } | Transport::CloudHttp { .. } => HostTransport::http(
                    broker,
                    derived.adapter_manifest(env!("CARGO_PKG_VERSION")),
                    derived.egress_options(),
                ),
            }
        };
        let adapter = PluginAdapter::new(
            derived.clone(),
            env!("CARGO_PKG_VERSION"),
            codec,
            Arc::new(transport),
            store,
            targets,
        )
        .map_err(|e| e.to_string())?;
        Ok(vec![discovery::connect(
            adapter,
            self.spec(),
            derived,
            ctx.sightings,
        )])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn derived(id: &str) -> Derived {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/plugins")
                .join(id)
                .join("plugin.toml"),
        )
        .unwrap();
        wrath_plugin_host::PluginManifest::parse(&text)
            .unwrap()
            .derive()
            .unwrap()
    }

    #[test]
    fn a_plugin_cannot_take_a_name_the_hub_keeps() {
        assert!(id_problem("hub", false).is_some());
        assert!(id_problem("discovery", false)
            .unwrap()
            .contains("part of the hub"));
        assert_eq!(
            id_problem("cast", false),
            None,
            "a device integration not set up yields its id"
        );
        assert!(id_problem("cast", true)
            .unwrap()
            .contains("remove it before"));
        assert_eq!(id_problem("nuki", false), None);
    }

    #[tokio::test]
    async fn bundled_tesla_starts_with_a_north_america_only_grant() {
        use wrath_adapter_vault::{OAuthBroker, SecretValue};

        let legacy = derived("tesla");
        let plan = legacy.http.oauth.as_ref().unwrap();
        let vault = Arc::new(VaultStore::in_memory());
        let oauth = OAuthBroker::disabled(vault.clone());
        let hosts = secret_hosts(&legacy, &Map::new());
        assert_eq!(hosts, ["fleet-api.prd.na.vn.cloud.tesla.com"]);
        let credential = OAuthCredential {
            token_url: plan.token_url.clone(),
            token_auth: plan.token_auth,
            client_id: "test-client".into(),
            client_secret: None,
            pkce_bootstrap: None,
            access_token: SecretValue::from_utf8("access"),
            refresh_token: Some(SecretValue::from_utf8("refresh")),
            scopes: vec![],
            allowed_hosts: hosts.clone(),
            expires_at: None,
        };
        oauth
            .register(legacy.principal(), OAUTH_ACCESS, credential)
            .unwrap();

        let tesla = bundled::catalog(None).remove("tesla").unwrap();
        let settings = tesla
            .validate(&DriverSettings {
                enabled: true,
                fields: Map::from_iter([
                    ("client_id".into(), "test-client".into()),
                    ("refresh_token".into(), "secret://refresh_token".into()),
                ]),
            })
            .unwrap();
        assert_eq!(secret_hosts(&tesla.derived, &settings.values).len(), 3);
        let dir = tempfile::tempdir().unwrap();
        let ctx = DriverContext {
            ready: watch::channel(None).0,
            mqtt: None,
            sightings: watch::channel(Arc::default()).1,
            data_dir: dir.path(),
            vault: Some(&vault),
            network: None,
        };
        assert_eq!(tesla.start(ctx, settings).await.unwrap().len(), 1);
        let saved = oauth
            .load_persisted_bundle(&legacy.principal(), OAUTH_ACCESS)
            .unwrap()
            .unwrap();
        assert_eq!(saved.allowed_hosts, hosts);
    }

    #[test]
    fn the_form_is_the_manifest_and_a_cleartext_secret_says_so() {
        let nuki = derived("nuki");
        let fields: Vec<FormField> = nuki.fields.iter().map(form_field).collect();
        let token = fields.iter().find(|f| f.key == "token").unwrap();
        assert_eq!(token.kind, FieldKind::Secret);
        assert!(
            token
                .help
                .starts_with("Bridge token crosses your network unencrypted."),
            "{}",
            token.help
        );
        let bridges = fields.iter().find(|f| f.key == "bridges").unwrap();
        assert_eq!(bridges.kind, FieldKind::Group);
        assert_eq!(bridges.fields.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn a_form_is_checked_against_the_derived_fields() {
        let nuki = derived("nuki");
        let empty = Map::new();
        let ok = serde_json::json!({ "bridges": [{ "name": "Hall", "host": "192.168.1.30" }], "token": "abc" });
        let checked = check_form(&nuki, ok.as_object().unwrap(), &empty, &BTreeSet::new()).unwrap();
        assert_eq!(
            checked.secrets.get("token").map(String::as_str),
            Some("abc")
        );
        assert!(
            !checked.values.contains_key("token"),
            "a secret is never kept with the settings"
        );
        assert_eq!(
            secret_hosts(&nuki, &checked.values),
            vec!["192.168.1.30".to_string()]
        );
        let missing =
            serde_json::json!({ "bridges": [{ "name": "Hall", "host": "192.168.1.30" }] });
        assert_eq!(
            check_form(
                &nuki,
                missing.as_object().unwrap(),
                &empty,
                &BTreeSet::new()
            )
            .unwrap_err()
            .field,
            "token"
        );
        let sealed = BTreeSet::from(["token".to_string()]);
        assert!(check_form(&nuki, missing.as_object().unwrap(), &empty, &sealed).is_ok());
        let outside = serde_json::json!({ "bridges": [{ "name": "Hall", "host": "8.8.8.8" }], "token": "abc" });
        assert_eq!(
            check_form(
                &nuki,
                outside.as_object().unwrap(),
                &empty,
                &BTreeSet::new()
            )
            .unwrap_err()
            .field,
            "bridges.host"
        );
        let unknown = serde_json::json!({ "color": "red" });
        assert!(check_form(
            &nuki,
            unknown.as_object().unwrap(),
            &empty,
            &BTreeSet::new()
        )
        .is_err());
        let govee = derived("govee-cloud");
        assert_eq!(
            secret_hosts(&govee, &Map::new()),
            vec!["openapi.api.govee.com".to_string()]
        );
    }
}
