//! The daemon-facing contract for an integration. Drivers own the interpretation of
//! settings. The daemon owns storage, the vault, discovery and supervision.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::watch;
use wrath_adapter_homekit::HomeKitBridgeConfig;
use wrath_adapter_vault::VaultStore;
use wrath_core::{
    Adapter, BusAction, EventBus, Grant, GrantEffect, GrantTarget, MountHook, PrincipalId,
    SafetyClass, SchemaPattern, ThingRecord,
};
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
    /// Same-owner vault names from earlier versions. Never included in guest settings.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub legacy_names: BTreeMap<String, String>,
}

impl ValidatedSettings {
    pub(crate) fn secret_name<'a>(&'a self, key: &'a str) -> &'a str {
        self.legacy_names.get(key).map_or(key, String::as_str)
    }

    pub(crate) fn section(&self) -> DriverSettings {
        let mut fields = self.values.clone();
        for key in &self.secrets {
            let name = self.secret_name(key);
            fields.insert(key.clone(), Value::String(format!("secret://{name}")));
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
    /// Retained only by integrations that check a sign-in during startup.
    pub ready: watch::Sender<Option<Result<(), String>>>,
    pub mqtt: Option<&'a crate::config::MqttSection>,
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
        let plugins = Plugins::configured(config, None);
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

/// The bridge can start before or after a device and can be edited while it stays mounted.
/// Hold the same policy snapshot through each mount so a restart cannot race an old pin.
#[derive(Clone)]
pub(crate) struct CriticalPins {
    bus: Arc<EventBus>,
    bridge: watch::Sender<Option<HomeKitBridgeConfig>>,
}

impl CriticalPins {
    pub(crate) fn new(bus: Arc<EventBus>) -> Self {
        Self {
            bus,
            bridge: watch::Sender::new(None),
        }
    }

    pub(crate) fn clear_bridge(&self) {
        self.bridge.send_replace(None);
    }

    /// Stopping the bridge revokes its grants. Restore pins for existing devices before
    /// accepting writes, excluding concurrent mounts until the new policy is in place.
    pub(crate) fn set_bridge(&self, config: HomeKitBridgeConfig) {
        self.bridge.send_modify(|bridge| {
            *bridge = Some(config);
            for record in self.bus.paths().list() {
                if record.owner.is_some() {
                    self.pin(&record, bridge.as_ref(), None);
                }
            }
        });
    }

    pub(crate) fn hook(&self, settings: Option<DriverSettings>) -> MountHook {
        let pins = self.clone();
        Arc::new(move |ctx, thing, _| {
            let Some(record) = pins.bus.paths().get(thing) else {
                return;
            };
            if record.owner.as_ref() == Some(ctx.principal()) {
                if let Some(alias) = settings.as_ref().and_then(|section| {
                    crate::plugins::legacy::channel_alias(record.primary_path.as_str(), section)
                }) {
                    if let Err(error) = pins.bus.paths().mount_alias(thing, alias) {
                        tracing::warn!(%error, "Could not keep the old channel path");
                    }
                }
                pins.pin(
                    &record,
                    pins.bridge.borrow().as_ref(),
                    Some(ctx.principal()),
                );
            }
        })
    }

    /// A path grant predates a new Thing, so it cannot authorize the first fact or request.
    /// Only a mount by the owner can grant access to the adapter and root.
    fn pin(
        &self,
        record: &ThingRecord,
        bridge: Option<&HomeKitBridgeConfig>,
        owner: Option<&PrincipalId>,
    ) {
        let root = PrincipalId::root();
        let homekit = PrincipalId::new("/adapters/homekit").expect("valid bridge principal");
        let grants = self.bus.grants();
        let path = &record.primary_path;
        let request = bridge
            .filter(|hk| {
                hk.scope.matches(path) && !hk.exclude.iter().any(|glob| glob.matches(path))
            })
            .map_or(
                GrantEffect::Ask,
                HomeKitBridgeConfig::critical_request_effect,
            );
        let schemas = record
            .schemas_emitted
            .iter()
            .chain(&record.schemas_accepted)
            .filter(|name| {
                wrath_adapter_sdk::schemas::PROTECTED_DEVICE_KINDS.contains(&name.family())
                    || matches!(name.family(), "printer3d" | "media.announce")
            })
            .filter(|name| {
                self.bus
                    .schemas()
                    .get(name)
                    .is_some_and(|s| s.safety == SafetyClass::Critical)
            })
            .collect::<std::collections::BTreeSet<_>>();
        for schema in schemas {
            let target = GrantTarget::Thing(record.thing_id);
            let exact = SchemaPattern::Exact(schema.clone());
            // Retire obsolete policy pins in either direction, preserving explicit denials.
            for grant in grants.list_for_principal(&homekit) {
                if grant.target == target
                    && grant.action == BusAction::Request
                    && grant.effect != GrantEffect::Deny
                    && grant.schema.matches(schema)
                    && (grant.effect != request || grant.schema != exact)
                {
                    if let Err(error) = grants.revoke_grant(grant.id, &root) {
                        tracing::warn!(%error, %path, "Could not revoke an earlier device grant");
                    }
                }
            }
            let pin = |principal: &PrincipalId, action, effect| {
                if grants.list_for_principal(principal).iter().any(|g| {
                    g.target == target
                        && g.action == action
                        && g.schema == exact
                        && g.effect == effect
                }) {
                    return;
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
            };
            pin(&homekit, BusAction::Request, request);
            pin(&homekit, BusAction::Receive, GrantEffect::Allow);
            if let Some(owner) = owner {
                pin(owner, BusAction::Emit, GrantEffect::Allow);
                pin(owner, BusAction::Receive, GrantEffect::Allow);
                pin(&root, BusAction::Request, GrantEffect::Allow);
                pin(&root, BusAction::Receive, GrantEffect::Allow);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_core::{Path as ThingPath, PathGlob};

    #[test]
    fn changing_bridge_policy_replaces_pins_for_every_critical_plugin_trait() {
        let bus = EventBus::new("bridge-pins");
        crate::plugins::schemas::register(&bus).unwrap();
        let pins = CriticalPins::new(bus.clone());
        let bridge = PrincipalId::new("/adapters/homekit").unwrap();
        let device = ThingPath::new("/rooms/entry/device").unwrap();
        let schemas = crate::plugins::schemas::hub_schemas()
            .into_iter()
            .filter(|schema| schema.safety == SafetyClass::Critical)
            .map(|schema| schema.name)
            .collect::<Vec<_>>();
        assert!(!schemas.is_empty());
        let thing = bus
            .paths()
            .register_owned(
                device.clone(),
                schemas.clone(),
                schemas.clone(),
                PrincipalId::new("/adapters/plugin").unwrap(),
            )
            .unwrap();

        for (direct, excluded, expected) in [
            (false, false, GrantEffect::Ask),
            (true, false, GrantEffect::Allow),
            (true, true, GrantEffect::Ask),
            (true, false, GrantEffect::Allow),
            (false, false, GrantEffect::Ask),
        ] {
            pins.set_bridge(HomeKitBridgeConfig {
                allow_critical_control: direct,
                exclude: if excluded {
                    vec![PathGlob::new(device.as_str()).unwrap()]
                } else {
                    vec![]
                },
                ..HomeKitBridgeConfig::default()
            });
            let grants = bus.grants().list_for_principal(&bridge);
            for schema in &schemas {
                let effects = grants
                    .iter()
                    .filter(|grant| {
                        grant.target == GrantTarget::Thing(thing)
                            && grant.action == BusAction::Request
                            && grant.schema.matches(schema)
                    })
                    .map(|grant| grant.effect)
                    .collect::<Vec<_>>();
                assert_eq!(effects, [expected], "{schema}");
            }
        }
    }
}
