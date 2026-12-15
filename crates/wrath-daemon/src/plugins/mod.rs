//! Plugins: two files in `<data_dir>/plugins/<id>/` the hub runs like a built-in integration.
//!
//! At start the hub reads every folder there through the same loader `wrath plugins test` and
//! `wrath plugins install` use ([`wrath_plugin_host::package::load_plugin`]): a plain folder
//! named after the plugin's id, a `plugin.toml` that derives and a `codec.js` that compiles. A
//! folder that fails any check is left out, fail closed, with one plain sentence in the log.
//!
//! Before any plugin mounts a Thing the hub registers its own definition of every standard trait
//! as root ([`schemas`]), so a plugin's lock is Critical because the hub says so. Each installed
//! plugin is listed in the app's catalog with the setup form its manifest derives; its secrets
//! are sealed in the vault under `/adapters/<id>`, and only their names are kept beside the
//! settings in `<data_dir>/plugin-settings/<id>.json`.

pub mod bundled;
pub use bundled::install_bundled_plugin;
pub mod manage;
pub mod schemas;

/// The plugin host, for the `wrath plugins` command: the same loader, replay and lint.
pub use wrath_plugin_host as host;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::watch;
use wrath_adapter_vault::{EgressBroker, OAuthCredential, VaultStore};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, Grant, GrantEffect, GrantTable,
    GrantTarget, MountHook, PrincipalId, SafetyClass, SchemaName, SchemaPattern,
};
use wrath_plugin_host::engine::{PluginAdapter, Target};
use wrath_plugin_host::manifest::{
    Derived, FieldKind as PluginFieldKind, FieldSpec, OAuthPlan, Transport, OAUTH_ACCESS,
};
use wrath_plugin_host::package::{load_plugin, LoadedPlugin};
use wrath_plugin_host::tcp::{TcpLanBroker, TcpLanPolicy};
use wrath_plugin_host::transport::HostTransport;
use wrath_plugin_host::udp::{UdpLanBroker, UdpLanPolicy};
use wrath_plugin_host::{FileKv, PsychoScriptCodec};
use wrath_protocol::{
    AddMethod, CatalogEntry, CatalogState, FieldKind, FormField, IntegrationConnection,
    SelectOption,
};

/// The folder under the data folder that holds one folder per installed plugin.
pub const PLUGINS_DIR: &str = "plugins";
/// Where each added plugin's settings are kept, by id.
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
    /// Its id, which is also its integration id.
    pub id: &'static str,
    pub dir: PathBuf,
    pub derived: Derived,
    pub codec: Arc<PsychoScriptCodec>,
}

/// What is kept for a plugin added from the app: never a secret, only which secrets are sealed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PluginSettings {
    pub enabled: bool,
    #[serde(default)]
    pub values: Map<String, Value>,
    #[serde(default)]
    pub secrets: Vec<String>,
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
    bundled: BTreeMap<&'static str, Derived>,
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

fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("json.new");
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, path)
}

impl Plugins {
    /// The plugins in `<data_dir>/plugins`, none loaded yet.
    pub fn new(data_dir: &Path, network: Option<PluginNetwork>) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            network,
            bundled: bundled::catalog(),
            snapshot: watch::Sender::new(Arc::default()),
        }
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
            if self.get(&name).is_some() {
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

    /// Plugin ids that have saved settings in `<data_dir>/plugin-settings/<id>.json`.
    pub fn saved_ids(&self) -> Vec<String> {
        let dir = self.data_dir.join(SETTINGS_DIR);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut ids: Vec<String> = entries
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()))
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    return None;
                }
                let id = name.strip_suffix(".json")?;
                (!id.is_empty()).then(|| id.to_string())
            })
            .collect();
        ids.sort();
        ids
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
            Arc::make_mut(plugins).entries.insert(id.to_owned(), Err(reason.to_owned()));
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
        self.snapshot.send_if_modified(|plugins| Arc::make_mut(plugins).builtins.remove(id));
    }

    fn read_one(
        &self,
        dir: &Path,
        name: &str,
        set_up: &dyn Fn(&str) -> bool,
    ) -> Result<LoadedPlugin, String> {
        let ranges: Option<Vec<&str>> = self
            .network
            .as_ref()
            .map(|n| n.lan_ranges.iter().map(String::as_str).collect());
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
                id: Box::leak(name.to_owned().into_boxed_str()),
                dir,
                derived: loaded.derived,
                codec: loaded.codec,
            })
        });
        Ok(())
    }

    /// Run the same loader without making the bundle visible until Add succeeds.
    pub(crate) fn stage_bundle(
        &self,
        id: &str,
    ) -> std::io::Result<(Arc<Installed>, bundled::StagedBundle)> {
        let staged = bundled::stage(&self.data_dir, id)?;
        // The bundle catalog excludes all built-in ids.
        let loaded = self.read_one(&staged.dir, id, &|_| false).map_err(std::io::Error::other)?;
        let plugin = Arc::new(Installed {
            id: staged.id,
            dir: staged.target.clone(),
            derived: loaded.derived,
            codec: loaded.codec,
        });
        Ok((plugin, staged))
    }

    fn publish(&self, name: &str, plugin: impl FnOnce() -> Arc<Installed>) {
        if self.snapshot.send_if_modified(|plugins| {
            if plugins.builtins.contains(name) || matches!(plugins.entries.get(name), Some(Ok(_))) {
                return false;
            }
            Arc::make_mut(plugins).entries.insert(name.to_owned(), Ok(plugin()));
            true
        }) {
            tracing::info!(plugin = %name, "loaded the plugin");
        }
    }

    /// The plugin `id`, when it is loaded.
    pub fn get(&self, id: &str) -> Option<Arc<Installed>> {
        self.snapshot.borrow().entries.get(id)?.as_ref().ok().cloned()
    }

    /// Every loaded plugin, by id.
    pub fn all(&self) -> Vec<Arc<Installed>> {
        let plugins = self.snapshot.borrow().clone();
        plugins.entries.values().filter_map(|p| p.as_ref().ok()).cloned().collect()
    }

    /// A local install always wins, including a folder that failed to load. A missing
    /// plugin with existing settings requires recovery, not a second Add.
    pub(crate) fn available_bundle(&self, id: &str) -> Option<&Derived> {
        let derived = self.bundled.get(id)?;
        let folder = self.folder();
        match std::fs::symlink_metadata(&folder) {
            Ok(meta) if meta.is_dir() => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
        if self.settings_file(id).try_exists().ok()? {
            return None;
        }
        match std::fs::symlink_metadata(folder.join(id)) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(derived),
            _ => None,
        }
    }

    /// Installed and available plugins share the same manifest-derived form.
    pub(crate) fn catalog(&self, watch: bool) -> Vec<CatalogEntry> {
        let installed = self.all();
        let mut entries = Vec::new();
        for plugin in &installed {
            let state = if self.settings(plugin.id).is_some() {
                CatalogState::Added
            } else {
                CatalogState::NotAdded
            };
            entries.push(catalog_entry(plugin, state, watch));
        }
        for id in self.bundled.keys() {
            if installed.iter().any(|plugin| plugin.id == *id) {
                continue;
            }
            if let Some(derived) = self.available_bundle(id) {
                entries.push(manifest_entry(derived, CatalogState::NotAdded, watch));
            }
        }
        // Keep the picker description short, preserving custom descriptions on disk.
        if let Some(ring) = self.bundled.get("ring") {
            if let Some(entry) = entries.iter_mut().find(|entry| entry.id == "ring" && entry.summary == ring.summary) {
                entry.summary = "Button presses, motion and battery levels from Ring devices.".into();
            }
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        entries
    }

    /// The folders that were not loaded, with why.
    pub fn refused(&self) -> BTreeMap<String, String> {
        let plugins = self.snapshot.borrow().clone();
        plugins.entries
            .iter()
            .filter_map(|(id, p)| p.as_ref().err().map(|reason| (id.clone(), reason.clone())))
            .collect()
    }

    fn settings_file(&self, id: &str) -> PathBuf {
        self.data_dir.join(SETTINGS_DIR).join(format!("{id}.json"))
    }

    /// The private store of `id`.
    pub fn state_file(&self, id: &str) -> PathBuf {
        self.data_dir.join(STATE_DIR).join(format!("{id}.json"))
    }

    /// What is kept for `id`, when it was added.
    pub fn settings(&self, id: &str) -> Option<PluginSettings> {
        let text = std::fs::read_to_string(self.settings_file(id)).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Keeps `settings` for `id`.
    pub fn keep_settings(&self, id: &str, settings: &PluginSettings) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(settings).map_err(std::io::Error::other)?;
        write_atomically(&self.settings_file(id), &bytes)
    }

    /// Forgets what was kept for `id`: its settings and its private store.
    pub fn forget(&self, id: &str) -> std::io::Result<()> {
        for file in [self.settings_file(id), self.state_file(id)] {
            match std::fs::remove_file(&file) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
                _ => {}
            }
        }
        Ok(())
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

/// The catalog entry of an installed plugin.
pub fn catalog_entry(installed: &Installed, state: CatalogState, watch_only: bool) -> CatalogEntry {
    manifest_entry(&installed.derived, state, watch_only)
}

fn manifest_entry(derived: &Derived, state: CatalogState, watch_only: bool) -> CatalogEntry {
    let blocked = (watch_only && derived.controls_devices)
        .then(|| crate::catalog::WATCH_ONLY_MESSAGE.to_string());
    CatalogEntry {
        id: derived.id.clone(),
        name: derived.name.clone(),
        category: derived.category.clone(),
        summary: derived.summary.clone(),
        connection: match derived.connection() {
            wrath_plugin_host::manifest::Connection::Local => IntegrationConnection::Local,
            wrath_plugin_host::manifest::Connection::Cloud => IntegrationConnection::Cloud,
        },
        add: AddMethod::Form,
        state,
        allowed: blocked.is_none(),
        blocked_reason: blocked,
        fields: derived.fields.iter().map(form_field).collect(),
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
            if text.chars().count() > 256 {
                return problem(key, format!("{label} is at most 256 characters."));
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
            if !local {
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
            PluginFieldKind::Secret => {
                checked.secrets.contains_key(&spec.key) || sealed.contains(&spec.key)
            }
            _ => checked.values.contains_key(&spec.key),
        };
        if !present {
            return problem(&spec.key, format!("{} needs {}.", derived.name, spec.label));
        }
    }
    Ok(checked)
}

/// The addresses a secret may be sent to: the cloud's host, or every address typed in the form.
pub fn secret_hosts(derived: &Derived, values: &Map<String, Value>) -> Vec<String> {
    match &derived.transport {
        Transport::CloudHttp { host, .. } => vec![host.clone()],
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

/// The Critical schemas a plugin's Things use, by the hub's own table.
fn critical_schemas(derived: &Derived) -> Vec<SchemaName> {
    derived
        .emitted_schemas()
        .into_iter()
        .chain(derived.accepted_schemas())
        .filter(|s| {
            schemas::descriptor(s.family()).is_some_and(|d| d.safety == SafetyClass::Critical)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// A plugin, with each Critical Thing pinned as it mounts: a path grant cannot cover a Thing
/// that is newer than it, so the plugin may report and answer for the lock it just mounted and
/// the owner may use it, and a family member still waits for an approval.
struct PinCritical {
    inner: Arc<dyn Adapter>,
    grants: Arc<GrantTable>,
    critical: Vec<SchemaName>,
}

#[async_trait]
impl Adapter for PinCritical {
    fn manifest(&self) -> &AdapterManifest {
        self.inner.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let grants = Arc::clone(&self.grants);
        let critical = self.critical.clone();
        let hook: MountHook = Arc::new(move |ctx, thing, _path| {
            let root = PrincipalId::root();
            let plugin = ctx.principal().clone();
            for schema in &critical {
                for (principal, action) in [
                    (&plugin, BusAction::Emit),
                    (&plugin, BusAction::Receive),
                    (&root, BusAction::Request),
                    (&root, BusAction::Receive),
                ] {
                    let grant = Grant::new(
                        principal.clone(),
                        action,
                        GrantTarget::Thing(thing),
                        SchemaPattern::Exact(schema.clone()),
                        GrantEffect::Allow,
                        root.clone(),
                    );
                    if let Err(err) = grants.add_grant(grant) {
                        tracing::warn!(error = %err, "a plugin's Critical device could not be pinned");
                    }
                }
            }
        });
        let ctx = if self.critical.is_empty() {
            ctx
        } else {
            ctx.with_mount_hook(hook)
        };
        self.inner.run(ctx, shutdown).await
    }
}

/// A replacement manifest cannot move previously sealed inputs to another service.
fn same_service(plan: &OAuthPlan, credential: &OAuthCredential, hosts: &[String]) -> bool {
    credential.allowed_hosts == hosts
        && credential.token_url == plan.token_url
        && credential.token_auth == plan.token_auth
        && credential.pkce_bootstrap.as_ref().map(|p| (&p.auth_code_url, &p.redirect_uri))
            == plan.bootstrap.as_ref().map(|p| (&p.auth_code_url, &p.redirect_uri))
}

/// Builds the Adapter that runs `installed` with its saved settings: its own socket or the
/// vault's broker, its private store on disk, and its Critical Things pinned as they mount.
pub async fn build(
    installed: &Installed,
    plugins: &Plugins,
    grants: &Arc<GrantTable>,
    vault: Option<&Arc<VaultStore>>,
) -> Result<Arc<dyn Adapter>, String> {
    let derived = &installed.derived;
    let settings = plugins.settings(installed.id).ok_or_else(|| {
        format!(
            "{} has no saved settings; add it again from the app",
            derived.name
        )
    })?;
    let targets = Target::from_settings(derived, &Value::Object(settings.values.clone()));
    let transport = if derived.tcp.is_some() {
        let policy = TcpLanPolicy::from_derived(derived).map_err(|e| e.to_string())?;
        HostTransport::tcp(Arc::new(TcpLanBroker::new(policy)))
    } else {
        match &derived.transport {
            Transport::Udp { .. } => {
                let policy = UdpLanPolicy::from_capabilities(&derived.capabilities)
                    .map_err(|e| e.to_string())?;
                let bind = plugins.network().map_or(Ipv4Addr::UNSPECIFIED, |n| n.bind);
                let mut broker = UdpLanBroker::bind_on(policy, bind)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(network) = plugins.network() {
                    broker = broker
                        .with_broadcast_address(network.broadcast)
                        .map_err(|e| e.to_string())?;
                }
                HostTransport::udp(Arc::new(broker))
            }
            Transport::LanHttp { .. } | Transport::CloudHttp { .. } => {
                if !derived.secret_fields.is_empty() && vault.is_none() {
                    return Err(format!("{} keeps a secret, and the hub's vault is turned off; turn on [vault] in wrath.toml", derived.name));
                }
                let broker = match vault {
                    Some(store) => EgressBroker::with_http_oauth(Arc::clone(store)),
                    None => EgressBroker::new(Arc::new(VaultStore::in_memory())),
                };
                if let Some(plan) = &derived.http.oauth {
                    let hosts = secret_hosts(derived, &settings.values);
                    let saved = broker
                        .oauth()
                        .load_persisted_bundle(&derived.principal(), OAUTH_ACCESS)
                        .map_err(|e| e.to_string())?;
                    if saved.is_none_or(|cred| !same_service(plan, &cred, &hosts)) {
                        return Err(format!("Sign in to {} again from its settings.", derived.name));
                    }
                }
                HostTransport::http(
                    Arc::new(broker),
                    derived.adapter_manifest(env!("CARGO_PKG_VERSION")),
                    derived.egress_options(),
                )
            }
        }
    };
    let adapter = PluginAdapter::new(
        derived.clone(),
        env!("CARGO_PKG_VERSION"),
        Arc::clone(&installed.codec) as Arc<dyn wrath_plugin_host::CodecRunner>,
        Arc::new(transport),
        Arc::new(FileKv::new(plugins.state_file(installed.id))),
        targets,
    )
    .map_err(|e| e.to_string())?;
    Ok(Arc::new(PinCritical {
        inner: Arc::new(adapter),
        grants: Arc::clone(grants),
        critical: critical_schemas(derived),
    }))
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
            id_problem("wiz", false),
            None,
            "a device integration not set up yields its id"
        );
        assert!(id_problem("wiz", true)
            .unwrap()
            .contains("remove it before"));
        assert_eq!(id_problem("nuki", false), None);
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
        assert_eq!(
            critical_schemas(&nuki),
            vec![SchemaName::parse("lock@1").unwrap()]
        );
        assert!(critical_schemas(&derived("wiz")).is_empty());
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
