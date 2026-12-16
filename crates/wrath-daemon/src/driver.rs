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
    BusAction, EventBus, Grant, GrantEffect, GrantTarget, MountHook, PrincipalId,
    SafetyClass, SchemaPattern, ThingRecord,
};
use wrath_protocol::{CatalogEntry, CatalogState};

use crate::config::DaemonConfig;
use crate::plugins::{Installed, PluginNetwork, Plugins};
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

// One row per Rust integration, in startup order. The field is also the public id.
// Manifest ids (including translated sections) stay open-ended.
macro_rules! builtins {
    ($($variant:ident => $field:ident, $name:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum BuiltinIntegration { $($variant,)* }

        impl BuiltinIntegration {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];
            pub const IDS: &'static [&'static str] = &[$(stringify!($field),)*];

            pub fn parse(raw: &str) -> Option<Self> {
                match raw {
                    $(stringify!($field) => Some(Self::$variant),)*
                    _ => None,
                }
            }

            pub const fn id(self) -> &'static str {
                match self { $(Self::$variant => stringify!($field),)* }
            }

            pub const fn display_name(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }

            /// Absent, present but disabled, or enabled.
            pub(crate) fn section(self, config: &DaemonConfig) -> Option<bool> {
                match self {
                    $(Self::$variant => builtins!(@section config, $field),)*
                }
            }

            pub(crate) fn replace(self, to: &mut DaemonConfig, from: Option<DaemonConfig>) {
                match self {
                    $(Self::$variant => builtins!(@replace to, from, $field),)*
                }
            }
        }
    };
    (@replace $to:ident, $from:ident, homekit_controller) => {{
        let (single, multiple) = $from.map(|c| (c.homekit_controller, c.homekit_controllers))
            .unwrap_or_default();
        $to.homekit_controller = single;
        $to.homekit_controllers = multiple;
    }};
    (@replace $to:ident, $from:ident, $field:ident) => {
        $to.$field = $from.and_then(|c| c.$field)
    };
    (@section $c:ident, federation) => {
        $c.federation.as_ref().map(|f| f.hub.as_ref().is_some_and(|h| h.enabled)
            || f.edge.as_ref().is_some_and(|e| e.enabled))
    };
    (@section $c:ident, homekit_controller) => {
        $c.homekit_controller.iter().chain(&$c.homekit_controllers)
            .map(|s| s.enabled).reduce(|a, b| a || b)
    };
    (@section $c:ident, $field:ident) => { $c.$field.as_ref().map(|s| s.enabled) };
}

builtins! {
    Sun => sun, "Sunrise and sunset";
    Discovery => discovery, "Device discovery";
    Setup => setup, "Guided setup";
    HaBridge => ha_bridge, "Home Assistant";
    Hue => hue, "Philips Hue";
    Lutron => lutron, "Lutron Caseta";
    Insteon => insteon, "Insteon";
    HomeKit => homekit, "Apple Home";
    HomeKitController => homekit_controller, "HomeKit accessories";
    Http => http, "Webhooks and web polling";
    Mqtt => mqtt, "MQTT";
    EspHome => esphome, "ESPHome";
    ZWave => zwave, "Z-Wave";
    Matter => matter, "Matter";
    Aladdin => aladdin, "Genie Aladdin Connect";
    Presence => presence, "Presence";
    Energy => energy, "Energy";
    Weather => weather, "Weather";
    Config => config, "Home layout";
    Backup => backup, "Backups";
    Diagnostics => diagnostics, "Diagnostics";
    Helpers => helpers, "Helpers";
    Camera => camera, "Cameras";
    Voice => voice, "Voice control";
    Zigbee => zigbee, "Zigbee";
    AppleTv => appletv, "Apple TV";
    Cast => cast, "Google Cast";
    Ble => ble, "Bluetooth sensors";
    Alarm => alarm, "Alarm panel";
    AdaptiveLighting => adaptive_lighting, "Adaptive lighting";
    PowerCalc => powercalc, "Power estimates";
    Health => health, "Home health";
    Scheduler => scheduler, "Schedules";
    RoomPresence => room_presence, "Room presence";
    Nest => nest, "Google Nest";
    Federation => federation, "Linked hubs";
}

impl BuiltinIntegration {
    /// Section written by the app. The legacy single controller still uses the id.
    pub(crate) fn section_key(self) -> &'static str {
        if self == Self::HomeKitController { "homekit_controllers" } else { self.id() }
    }

    pub fn is_enabled(self, config: &DaemonConfig) -> bool {
        self.section(config) == Some(true)
    }

    pub(crate) fn controls_devices(self) -> bool {
        use BuiltinIntegration::*;
        match self {
            Sun | Discovery | Setup | HaBridge | Http | Presence | Energy | Weather
            | Diagnostics | Ble | PowerCalc | Health | RoomPresence => false,
            Hue | Lutron | Insteon | HomeKit | HomeKitController | Mqtt | EspHome | ZWave
            | Matter | Aladdin | Config | Backup | Helpers | Camera | Voice | Zigbee
            | AppleTv | Cast | Alarm | AdaptiveLighting | Scheduler | Nest | Federation => true,
        }
    }
}

// Native settings have already passed DaemonConfig validation. Plugins validate their
// manifest fields separately. Neither driver needs to serialize into the other's format.
#[async_trait]
pub trait IntegrationDriver: Send + Sync {
    type Spec;
    type Settings;
    /// Plugins transfer their settings into an adapter; native drivers borrow the hub snapshot.
    type StartSettings<'a>: std::borrow::Borrow<Self::Settings> + Send;
    type Context<'a>;
    type StartResult;

    fn id(&self) -> &str;
    fn spec(&self) -> Self::Spec;
    fn secret_uses(&self, settings: &Self::Settings) -> Vec<SecretUse>;
    fn backup_files(&self, config: &DaemonConfig) -> Vec<(String, PathBuf)>;
    async fn start(&self, ctx: Self::Context<'_>, settings: Self::StartSettings<'_>) -> Self::StartResult;
}

#[async_trait]
impl IntegrationDriver for BuiltinIntegration {
    type Spec = Result<crate::catalog::Spec, &'static str>;
    type Settings = DaemonConfig;
    type StartSettings<'a> = &'a DaemonConfig;
    type Context<'a> = &'a crate::runtime::IntegrationContext;
    type StartResult = Result<(), crate::DaemonError>;

    fn id(&self) -> &str {
        (*self).id()
    }

    fn spec(&self) -> Self::Spec {
        crate::catalog::builtin_spec(*self)
    }

    fn secret_uses(&self, config: &DaemonConfig) -> Vec<SecretUse> {
        crate::secret_uses::builtin_uses(*self, config)
    }

    fn backup_files(&self, config: &DaemonConfig) -> Vec<(String, PathBuf)> {
        crate::backup::builtin_files(*self, config)
    }

    async fn start(&self, ctx: Self::Context<'_>, config: &DaemonConfig) -> Self::StartResult {
        crate::runtime::start_builtin(*self, ctx, config).await
    }
}

/// An immutable view of the drivers available at one scan. A local package replaces
/// its embedded counterpart before any consumer sees the driver.
#[derive(Default)]
pub struct IntegrationRegistry {
    drivers: BTreeMap<String, Arc<Installed>>,
}

impl IntegrationRegistry {
    pub(crate) fn new(plugins: &Plugins) -> Self {
        let drivers = plugins
            .all()
            .into_iter()
            .map(|driver| (driver.id().to_owned(), driver))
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

    pub fn get(&self, id: &str) -> Option<&Installed> {
        self.drivers.get(id).map(Arc::as_ref)
    }

    pub(crate) fn backup_files<'a>(
        &'a self,
        config: &'a DaemonConfig,
    ) -> impl Iterator<Item = (String, PathBuf)> + 'a {
        self.drivers
            .values()
            .flat_map(move |driver| driver.backup_files(config))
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
    fn builtin_catalog_and_startup_order_cover_the_same_drivers() {
        // JSON retains the names of absent optional sections as null.
        let sections = serde_json::to_value(DaemonConfig::default()).unwrap();
        let mut listed = crate::catalog::catalog_ids();
        let mut seen = std::collections::BTreeSet::new();
        for &driver in BuiltinIntegration::ALL {
            let id = driver.id();
            assert!(seen.insert(id), "duplicate built-in {id}");
            assert!(sections.get(id).is_some(), "missing [{id}]");
            assert!(sections.get(driver.section_key()).is_some(), "missing managed key for {id}");
            assert_eq!(BuiltinIntegration::parse(id), Some(driver));
            match driver.spec() {
                Ok(spec) => {
                    assert_eq!(spec.id, id);
                    assert_eq!(listed.next(), Some(id));
                    assert_eq!(crate::catalog::hub_part_reason(id), None);
                }
                Err(reason) => {
                    assert!(!reason.is_empty());
                    assert!(crate::catalog::spec(id).is_none());
                }
            }
        }
        assert_eq!(listed.next(), None);
        assert!(BuiltinIntegration::ALL
            .iter()
            .map(|d| d.id())
            .eq(crate::integrations::INTEGRATION_IDS.iter().copied()));
    }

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
