//! The daemon-facing contract for an integration. Drivers own the interpretation of
//! settings. The daemon owns storage, the vault, discovery and supervision.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use wrath_adapter_vault::VaultStore;
use wrath_core::Adapter;
use wrath_protocol::{CatalogEntry, CatalogState};

use crate::config::DaemonConfig;
use crate::plugins::{PluginNetwork, Plugins};
use crate::secret_uses::SecretUse;

/// One [integrations.<id>] table. Secret fields must be vault references.
#[derive(Clone, Serialize, Deserialize)]
pub struct DriverSettings {
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

fn enabled() -> bool {
    true
}

impl std::fmt::Debug for DriverSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriverSettings")
            .field("enabled", &self.enabled)
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The validated values and the names of the sealed inputs, never their contents.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ValidatedSettings {
    pub enabled: bool,
    #[serde(default)]
    pub values: Map<String, Value>,
    #[serde(default)]
    pub secrets: Vec<String>,
}

impl ValidatedSettings {
    pub(crate) fn section(&self) -> DriverSettings {
        let mut fields = self.values.clone();
        for key in &self.secrets {
            fields.insert(key.clone(), Value::String(format!("secret://{key}")));
        }
        // "enabled" switches the integration itself. A manifest may also have
        // its own field with that name; a dash is never legal in a field key.
        if let Some(value) = fields.remove("enabled") {
            fields.insert("field-enabled".into(), value);
        }
        DriverSettings {
            enabled: self.enabled,
            fields,
        }
    }
}

impl DriverSettings {
    pub(crate) fn render(
        &self,
        id: &str,
        names: &BTreeMap<String, String>,
    ) -> std::io::Result<String> {
        let mut sections = toml::Table::new();
        let section = toml::Value::try_from(self).map_err(std::io::Error::other)?;
        sections.insert(id.into(), section);
        Ok(crate::catalog::render_managed_file(
            "integrations",
            sections,
            names,
        ))
    }
}

/// The wire catalog already defines the identity, connection, fields and pairing steps.
pub struct IntegrationSpec {
    pub entry: CatalogEntry,
    pub controls_devices: bool,
    pub mdns: Option<String>,
    pub ssdp_st: Option<String>,
}

/// Active discoveries by fingerprint. Withdrawals remove the corresponding entry.
pub type Sightings = BTreeMap<String, Arc<wrath_adapter_discovery::DiscoveryFoundPayload>>;

pub struct DriverContext<'a> {
    pub sightings: tokio::sync::watch::Receiver<Arc<Sightings>>,
    pub data_dir: &'a Path,
    pub vault: Option<&'a Arc<VaultStore>>,
    pub network: Option<&'a PluginNetwork>,
}

#[async_trait]
pub trait IntegrationDriver: Send + Sync {
    fn id(&self) -> &str;
    fn spec(&self) -> IntegrationSpec;
    fn validate(&self, settings: &DriverSettings) -> Result<ValidatedSettings, String>;
    fn secret_uses(&self, settings: &ValidatedSettings) -> Vec<SecretUse>;
    fn backup_files(&self, data_dir: &Path) -> Vec<(String, PathBuf)>;
    async fn start(
        &self,
        ctx: DriverContext<'_>,
        settings: ValidatedSettings,
    ) -> Result<Vec<Arc<dyn Adapter>>, String>;
}

/// An immutable view of the drivers available at one scan. A local package replaces
/// its embedded counterpart before any consumer sees the driver.
#[derive(Default)]
pub struct IntegrationRegistry {
    drivers: BTreeMap<String, Arc<dyn IntegrationDriver>>,
}

impl IntegrationRegistry {
    pub(crate) fn new(plugins: &Plugins) -> Self {
        let drivers = plugins
            .all()
            .into_iter()
            .map(|driver| (driver.id().to_owned(), driver as Arc<dyn IntegrationDriver>))
            .collect();
        Self { drivers }
    }

    /// Offline checks use the same override, validation and ownership rules as startup.
    pub(crate) fn configured(config: &DaemonConfig) -> Self {
        if config.integrations.is_empty()
            && !config
                .daemon
                .data_dir
                .join(crate::plugins::PLUGINS_DIR)
                .is_dir()
        {
            return Self::default();
        }
        let plugins = Plugins::new(&config.daemon.data_dir, None);
        plugins.scan(&|id| crate::managed::has_native_section(config, id));
        Self::new(&plugins)
    }

    pub fn get(&self, id: &str) -> Option<&dyn IntegrationDriver> {
        self.drivers.get(id).map(Arc::as_ref)
    }

    pub(crate) fn backup_files<'a>(
        &'a self,
        data_dir: &'a Path,
    ) -> impl Iterator<Item = (String, PathBuf)> + 'a {
        self.drivers
            .values()
            .flat_map(move |driver| driver.backup_files(data_dir))
    }

    pub(crate) fn catalog(
        &self,
        config: &DaemonConfig,
        base: &DaemonConfig,
        watch: bool,
    ) -> Vec<CatalogEntry> {
        self.drivers
            .values()
            .map(|driver| {
                let IntegrationSpec {
                    mut entry,
                    controls_devices,
                    ..
                } = driver.spec();
                let id = driver.id();
                if base.integrations.contains_key(id) {
                    entry.state = CatalogState::AddedInConfigFile;
                } else if config.integrations.contains_key(id) {
                    entry.state = CatalogState::Added;
                }
                if watch && controls_devices {
                    entry.allowed = false;
                    entry.blocked_reason = Some(crate::catalog::WATCH_ONLY_MESSAGE.to_owned());
                }
                entry
            })
            .collect()
    }
}

/// Pin only the Critical device schemas on this particular mount. A path grant
/// predates a new Thing, so it cannot authorize the first fact or request.
pub(crate) fn critical_pins(bus: Arc<wrath_core::EventBus>) -> wrath_core::MountHook {
    use wrath_core::{
        BusAction, Grant, GrantEffect, GrantTarget, PrincipalId, SafetyClass, SchemaPattern,
    };
    let root = PrincipalId::root();
    let homekit = PrincipalId::new("/adapters/homekit").expect("valid bridge principal");
    Arc::new(move |ctx, thing, path| {
        let Some(record) = bus.paths().get(thing) else {
            return;
        };
        if record.owner.as_ref() != Some(ctx.principal()) {
            return;
        }
        let grants = bus.grants();
        let schemas = record
            .schemas_emitted
            .iter()
            .chain(&record.schemas_accepted)
            .filter(|name| {
                wrath_adapter_sdk::schemas::PROTECTED_DEVICE_KINDS.contains(&name.family())
            })
            .filter(|name| {
                bus.schemas()
                    .get(name)
                    .is_some_and(|s| s.safety == SafetyClass::Critical)
            })
            .collect::<std::collections::BTreeSet<_>>();
        for schema in schemas {
            let target = GrantTarget::Thing(thing);
            // Never let an older pinned Allow outrank the bridge's approval rule.
            for grant in grants.list_for_principal(&homekit) {
                if grant.target == target
                    && grant.action == BusAction::Request
                    && grant.effect == GrantEffect::Allow
                    && grant.schema.matches(schema)
                {
                    if let Err(error) = grants.revoke_grant(grant.id, &root) {
                        tracing::warn!(%error, %path, "Could not revoke an earlier device grant");
                    }
                }
            }
            let exact = SchemaPattern::Exact(schema.clone());
            for (principal, action, effect) in [
                (&homekit, BusAction::Request, GrantEffect::Ask),
                (&homekit, BusAction::Receive, GrantEffect::Allow),
                (ctx.principal(), BusAction::Emit, GrantEffect::Allow),
                (ctx.principal(), BusAction::Receive, GrantEffect::Allow),
                (&root, BusAction::Request, GrantEffect::Allow),
                (&root, BusAction::Receive, GrantEffect::Allow),
            ] {
                if grants.list_for_principal(principal).iter().any(|g| {
                    g.target == target
                        && g.action == action
                        && g.schema == exact
                        && g.effect == effect
                }) {
                    continue;
                }
                let grant = Grant::new(
                    principal.clone(),
                    action,
                    target.clone(),
                    exact.clone(),
                    effect,
                    root.clone(),
                );
                if let Err(error) = grants.add_grant(grant) {
                    tracing::warn!(%error, %path, "Could not pin access to a Critical device");
                }
            }
        }
    })
}
