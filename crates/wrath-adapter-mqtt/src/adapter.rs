//! `MqttAdapter`: bridges an MQTT broker (with Home Assistant MQTT Discovery and Tasmota's
//! own discovery) onto the Wrath EventBus using only the public `wrath-core` adapter API.
//!
//! This is the I/O shell. What a payload means lives in the pure modules:
//! [`crate::discovery`] (HA discovery), [`crate::tasmota`] (Tasmota discovery) and
//! [`crate::codec`] (MQTT messages to and from Wrath's standard traits).
//!
//! # Critical entities
//!
//! A lock, cover, valve or alarm panel mounts with its `SafetyClass::Critical` trait
//! (`lock@1`, `cover@1`, `valve@1`, `security_system@1`) and accepts nothing else, so the hub's
//! Critical rules (pinning, approval) always apply to it. A write to one is never reported as
//! done until the device's own state report says so.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::watch;
use wrath_adapter_sdk::schemas as sdk;
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SandboxCapability, SchemaName, SchemaPattern, SubscriberClass,
    ThingId,
};
use tracing::{debug, warn};

use crate::codec;
use crate::discovery::{
    parse_device_discovery, DeviceComponentEntry, DeviceDiscoveryTopic, DeviceMetadata,
    DiscoveryComponent, DiscoveryConfig, DiscoveryTopic,
};
use crate::schemas;
use crate::tasmota::{self, TasmotaDevice, TasmotaKind, TasmotaTopic};
use crate::transport::{MqttMessage, MqttTransport, MqttTransportEvent, QoS};

/// Default maximum number of concurrently mounted MQTT-discovered Things.
pub const DEFAULT_MAX_MOUNTED_THINGS: usize = 2048;

/// Default maximum number of retired path tombstones retained in memory.
pub const DEFAULT_MAX_RETIRED_PATHS: usize = 2048;

/// Default topic prefix Tasmota announces itself under (`SetOption19 0`).
pub const DEFAULT_TASMOTA_DISCOVERY_PREFIX: &str = "tasmota/discovery";

/// Configuration for [`MqttAdapter`].
#[derive(Debug, Clone)]
pub struct MqttAdapterConfig {
    pub name: String,
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub discovery_prefix: String,
    pub egress: EgressRule,
    pub birth_topic: Option<String>,
    pub birth_payload: String,
    pub max_mounted_things: usize,
    pub max_retired_paths: usize,
    /// Also report the older MQTT-only facts (`light.state@1`, `lock.state@1`) and take the
    /// older MQTT-only requests (`light.command.request@1`) on non-Critical entities, next to
    /// the standard traits. On by default so existing routines keep working.
    pub emit_legacy_schemas: bool,
    /// Where Tasmota's own discovery is read from; `None` turns it off.
    pub tasmota_discovery_prefix: Option<String>,
    /// Skip entities Zigbee2MQTT announces, for a hub whose Zigbee integration already reads
    /// the same Zigbee2MQTT bridge, so each device is mounted once.
    pub skip_z2m_bridge_devices: bool,
    /// Skip entities whose discovery `origin` name starts with one of these (compared without
    /// regard to case), for bridges another integration already covers.
    pub ignore_origin_prefixes: Vec<String>,
}

impl Default for MqttAdapterConfig {
    fn default() -> Self {
        Self {
            name: "wrath-adapter-mqtt".to_string(),
            principal: PrincipalId::new("/adapters/mqtt").expect("static principal valid"),
            owned_prefix: Path::new("/adapters/mqtt").expect("static prefix valid"),
            discovery_prefix: "homeassistant".to_string(),
            egress: EgressRule::LocalOnly {
                cidrs: vec![
                    "127.0.0.1/32".to_string(),
                    "10.0.0.0/8".to_string(),
                    "172.16.0.0/12".to_string(),
                    "192.168.0.0/16".to_string(),
                ],
            },
            birth_topic: None,
            birth_payload: "online".to_string(),
            max_mounted_things: DEFAULT_MAX_MOUNTED_THINGS,
            max_retired_paths: DEFAULT_MAX_RETIRED_PATHS,
            emit_legacy_schemas: true,
            tasmota_discovery_prefix: Some(DEFAULT_TASMOTA_DISCOVERY_PREFIX.to_string()),
            skip_z2m_bridge_devices: false,
            ignore_origin_prefixes: Vec::new(),
        }
    }
}

impl MqttAdapterConfig {
    /// Whether an entity announced by `config` belongs to a bridge this hub reads another way.
    pub fn skips(&self, config: &DiscoveryConfig) -> bool {
        if self.skip_z2m_bridge_devices && config.is_from_zigbee2mqtt() {
            return true;
        }
        let Some(origin) = config.origin.as_ref().and_then(|o| o.name.as_deref()) else {
            return false;
        };
        let origin = origin.trim().to_ascii_lowercase();
        self.ignore_origin_prefixes
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .any(|p| !p.is_empty() && origin.starts_with(&p))
    }
}

/// Public snapshot describing a mounted MQTT-discovered Thing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedThingInfo {
    pub unique_id: String,
    pub thing_id: ThingId,
    pub path: Path,
    pub component: DiscoveryComponent,
    pub name: Option<String>,
    pub device: Option<DeviceMetadata>,
    pub available: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum AvailabilityStatus {
    Up,
    Down,
}

struct ActiveBinding {
    topic_key: String,
    thing_id: ThingId,
    path: Path,
    config: DiscoveryConfig,
    emitted: Vec<SchemaName>,
    /// The schemas this Thing takes requests on.
    accepted: Vec<SchemaName>,
    /// Latest per-topic availability truth value (`topic -> online`).
    availability_states: BTreeMap<String, bool>,
    /// Last computed aggregate availability.
    aggregate_available: Option<bool>,
    /// Last known component state fields for multi-topic components (light, cover, climate, fan).
    cached_state: Map<String, Value>,
}

struct RetiredMount {
    emitted: Vec<SchemaName>,
    accepted: Vec<SchemaName>,
    unique_id: String,
    topic_key: String,
    thing_id: ThingId,
}

#[derive(Default)]
struct RegistryState {
    /// Active bindings keyed by stable `unique_id`.
    by_unique_id: HashMap<String, ActiveBinding>,
    /// Discovery topic slot -> `unique_id` (needed for empty-payload unmount!).
    topic_key_to_unique_id: HashMap<String, String>,
    /// `ThingId` -> `unique_id` (for routing inbound Wrath requests).
    thing_id_to_unique_id: HashMap<ThingId, String>,
    /// MQTT state/availability topic -> list of subscribed `unique_id`s.
    mqtt_topic_refs: HashMap<String, Vec<String>>,
    /// Previously mounted paths retained in bounded memory so remounting the same
    /// `(unique_id, topic_key)` keeps its stable `ThingId`, while a different `unique_id`
    /// triggers `replace_hardware`.
    retired_by_path: HashMap<Path, RetiredMount>,
    retired_order: VecDeque<Path>,
    /// Multi-entity discovery messages (device discovery, Tasmota) -> the topic keys they
    /// announced last, so an entity they stop announcing is removed.
    groups: HashMap<String, BTreeSet<String>>,
    /// Tasmota devices by MAC, as their last `config` message described them.
    tasmota_devices: HashMap<String, TasmotaDevice>,
    /// A Tasmota `sensors` message that arrived before its device's `config`.
    tasmota_pending_sensors: HashMap<String, Vec<u8>>,
}

/// Clean-room MQTT & Home Assistant MQTT Discovery Adapter.
pub struct MqttAdapter {
    config: MqttAdapterConfig,
    manifest: AdapterManifest,
    transport: Arc<dyn MqttTransport>,
    registry: Arc<RwLock<RegistryState>>,
}

impl MqttAdapter {
    /// Builds a new [`MqttAdapter`] over any [`MqttTransport`] implementation.
    pub fn new(config: MqttAdapterConfig, transport: Arc<dyn MqttTransport>) -> Self {
        let prefix_glob = PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))
            .expect("valid owned_prefix yields valid glob");

        let mut schemas_emitted: Vec<SchemaName> =
            schemas::all_mqtt_schemas().into_iter().map(|s| s.name).collect();
        schemas_emitted.push(SchemaName::adapter_health());

        let mut schemas_accepted = vec![
            schemas::light_command_request(),
            schemas::switch_command_request(),
            schemas::cover_command_request(),
            schemas::lock_command_request(),
            schemas::climate_command_request(),
            schemas::button_command_request(),
            schemas::fan_command_request(),
        ];
        schemas_accepted.extend([
            sdk::switch(),
            sdk::brightness(),
            sdk::color(),
            sdk::color_temp(),
            sdk::fan(),
            sdk::cover(),
            sdk::lock(),
            sdk::valve(),
            sdk::thermostat(),
            sdk::security_system(),
            schemas::number(),
            schemas::select(),
            schemas::scene(),
            schemas::humidifier(),
        ]);

        let bus_grants = vec![
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(prefix_glob.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::ExactPath(config.owned_prefix.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
            Grant::new(
                config.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(prefix_glob.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Mount,
                GrantTarget::PathGlob(prefix_glob),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(Path::new("/system/bus").expect("static bus path valid")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ];

        let manifest = AdapterManifest {
            name: config.name.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted,
            schemas_accepted,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(config.egress.clone())],
        };

        Self {
            config,
            manifest,
            transport,
            registry: Arc::new(RwLock::new(RegistryState::default())),
        }
    }

    /// Returns a snapshot of all currently mounted MQTT Things.
    pub fn mounted_things(&self) -> Vec<MountedThingInfo> {
        self.registry
            .read()
            .by_unique_id
            .values()
            .map(info_of)
            .collect()
    }

    /// Looks up a currently mounted MQTT Thing by its stable `unique_id`.
    pub fn thing_by_unique_id(&self, unique_id: &str) -> Option<MountedThingInfo> {
        self.registry.read().by_unique_id.get(unique_id).map(info_of)
    }

    async fn subscribe_discovery_topics(&self) -> Result<(), CoreError> {
        let prefix = self.config.discovery_prefix.trim_matches('/');
        // `<prefix>/+/+/config` and `<prefix>/+/+/+/config` also match device discovery
        // (`<prefix>/device/[<node_id>/]<object_id>/config`).
        let mut filters = vec![format!("{prefix}/+/+/config"), format!("{prefix}/+/+/+/config")];
        if let Some(tasmota) = self.tasmota_prefix() {
            filters.push(format!("{tasmota}/+/config"));
            filters.push(format!("{tasmota}/+/sensors"));
        }
        for filter in filters {
            self.transport
                .subscribe(&filter, QoS::AtLeastOnce)
                .await
                .map_err(|e| CoreError::Adapter(e.to_string()))?;
        }

        if let Some(birth_topic) = &self.config.birth_topic {
            let _ = self
                .transport
                .publish(
                    MqttMessage::new(birth_topic.clone(), self.config.birth_payload.as_bytes())
                        .with_qos(QoS::AtLeastOnce)
                        .with_retain(false),
                )
                .await;
        }
        Ok(())
    }

    fn tasmota_prefix(&self) -> Option<&str> {
        self.config
            .tasmota_discovery_prefix
            .as_deref()
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty())
    }

    /// Publishes the broker connection's health on the bridge Thing.
    fn publish_health(&self, ctx: &AdapterContext, thing: Option<ThingId>, payload: Value) {
        let Some(thing_id) = thing else {
            return;
        };
        let event = Event::fact(
            thing_id,
            self.config.owned_prefix.clone(),
            SchemaName::adapter_health(),
            payload,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(event) {
            debug!(error = %err, "could not publish the MQTT connection health");
        }
    }

    /// Resubscribes every active Thing state/availability topic after an MQTT reconnect.
    async fn resubscribe_active_topics(&self) {
        let active_topics: Vec<(String, QoS)> = {
            let reg = self.registry.read();
            reg.mqtt_topic_refs
                .iter()
                .map(|(topic, uids)| {
                    let max_qos = uids
                        .iter()
                        .filter_map(|uid| reg.by_unique_id.get(uid))
                        .map(|b| b.config.qos)
                        .max()
                        .unwrap_or(0);
                    (topic.clone(), QoS::from_u8(max_qos))
                })
                .collect()
        };

        for (topic, qos) in active_topics {
            if let Err(err) = self.transport.subscribe(&topic, qos).await {
                warn!(topic = %topic, error = %err, "failed to resubscribe active MQTT topic on reconnect");
            }
        }
    }

    async fn handle_mqtt_message(&self, ctx: &AdapterContext, msg: MqttMessage) {
        if let Some(device_topic) =
            DeviceDiscoveryTopic::parse(&msg.topic, &self.config.discovery_prefix)
        {
            self.handle_device_discovery(ctx, &device_topic, &msg.payload)
                .await;
            return;
        }
        if let Some(disc_topic) = DiscoveryTopic::parse(&msg.topic, &self.config.discovery_prefix) {
            if msg.payload.is_empty() {
                self.remove_topic_key(ctx, &disc_topic.topic_key()).await;
            } else {
                match DiscoveryConfig::parse_json(&disc_topic, &msg.payload) {
                    Ok(config) => self.upsert(ctx, &disc_topic, config).await,
                    Err(err) => {
                        warn!(topic = %disc_topic.topic_key(), error = %err, "ignoring invalid MQTT discovery config");
                    }
                }
            }
            return;
        }
        if let Some(prefix) = self.tasmota_prefix() {
            if let Some(tasmota_topic) = TasmotaTopic::parse(&msg.topic, prefix) {
                self.handle_tasmota(ctx, &tasmota_topic, &msg.payload).await;
                return;
            }
        }

        self.handle_data_publish(ctx, &msg);
    }

    async fn handle_device_discovery(
        &self,
        ctx: &AdapterContext,
        topic: &DeviceDiscoveryTopic,
        payload: &[u8],
    ) {
        let group = topic.group_key();
        if payload.is_empty() {
            self.apply_group(ctx, &group, Vec::new()).await;
            return;
        }
        let entries = match parse_device_discovery(topic, payload) {
            Ok(entries) => entries,
            Err(err) => {
                warn!(topic = %group, error = %err, "ignoring invalid MQTT device discovery config");
                return;
            }
        };
        let mut configs = Vec::new();
        for entry in entries {
            match entry {
                DeviceComponentEntry::Config(boxed) => configs.push(*boxed),
                DeviceComponentEntry::Removed(_) => {}
                DeviceComponentEntry::Invalid { key, reason } => {
                    warn!(topic = %group, component = %key, reason = %reason, "ignoring an invalid component of an MQTT device");
                }
            }
        }
        self.apply_group(ctx, &group, configs).await;
    }

    async fn handle_tasmota(&self, ctx: &AdapterContext, topic: &TasmotaTopic, payload: &[u8]) {
        let prefix = topic.prefix.clone();
        let config_group = topic.config_group();
        let sensors_group = topic.sensors_group();
        match topic.kind {
            TasmotaKind::Config => {
                if payload.is_empty() {
                    {
                        let mut reg = self.registry.write();
                        reg.tasmota_devices.remove(&topic.mac);
                        reg.tasmota_pending_sensors.remove(&topic.mac);
                    }
                    self.apply_group(ctx, &config_group, Vec::new()).await;
                    self.apply_group(ctx, &sensors_group, Vec::new()).await;
                    return;
                }
                let device = match tasmota::parse_config(topic, payload) {
                    Ok(device) => device,
                    Err(err) => {
                        warn!(mac = %topic.mac, error = %err, "ignoring an invalid Tasmota discovery config");
                        return;
                    }
                };
                let entities = match device.entities(&config_group, &prefix) {
                    Ok(entities) => entities,
                    Err(err) => {
                        warn!(mac = %topic.mac, error = %err, "ignoring an invalid Tasmota discovery config");
                        return;
                    }
                };
                let pending = {
                    let mut reg = self.registry.write();
                    if !reg.tasmota_devices.contains_key(&topic.mac)
                        && reg.tasmota_devices.len() >= self.config.max_mounted_things
                    {
                        warn!(mac = %topic.mac, "ignoring a Tasmota device: too many devices");
                        return;
                    }
                    reg.tasmota_devices.insert(topic.mac.clone(), device.clone());
                    reg.tasmota_pending_sensors.remove(&topic.mac)
                };
                let configs = parse_entities(entities);
                self.apply_group(ctx, &config_group, configs).await;
                if let Some(sensors) = pending {
                    self.apply_tasmota_sensors(ctx, &device, &sensors_group, &prefix, &sensors)
                        .await;
                }
            }
            TasmotaKind::Sensors => {
                if payload.is_empty() {
                    self.apply_group(ctx, &sensors_group, Vec::new()).await;
                    return;
                }
                let device = {
                    let mut reg = self.registry.write();
                    let device = reg.tasmota_devices.get(&topic.mac).cloned();
                    if device.is_none() {
                        let full = reg.tasmota_pending_sensors.len()
                            >= self.config.max_mounted_things
                            && !reg.tasmota_pending_sensors.contains_key(&topic.mac);
                        if !full {
                            reg.tasmota_pending_sensors
                                .insert(topic.mac.clone(), payload.to_vec());
                        }
                    }
                    device
                };
                if let Some(device) = device {
                    self.apply_tasmota_sensors(ctx, &device, &sensors_group, &prefix, payload)
                        .await;
                }
            }
        }
    }

    async fn apply_tasmota_sensors(
        &self,
        ctx: &AdapterContext,
        device: &TasmotaDevice,
        group: &str,
        prefix: &str,
        payload: &[u8],
    ) {
        match device.sensor_entities(group, prefix, payload) {
            Ok(entities) => {
                let configs = parse_entities(entities);
                self.apply_group(ctx, group, configs).await;
            }
            Err(err) => {
                warn!(mac = %device.mac, error = %err, "ignoring invalid Tasmota sensors");
            }
        }
    }

    /// Mounts what a multi-entity discovery message announces now and removes what it
    /// announced before and no longer does.
    async fn apply_group(
        &self,
        ctx: &AdapterContext,
        group: &str,
        entries: Vec<(DiscoveryTopic, DiscoveryConfig)>,
    ) {
        let new_keys: BTreeSet<String> = entries.iter().map(|(t, _)| t.topic_key()).collect();
        let old_keys = {
            let mut reg = self.registry.write();
            let known = reg.groups.contains_key(group);
            if !known && !new_keys.is_empty() && reg.groups.len() >= self.config.max_mounted_things
            {
                warn!(group = %group, "ignoring an MQTT device: too many devices");
                return;
            }
            let old = reg.groups.remove(group).unwrap_or_default();
            if !new_keys.is_empty() {
                reg.groups.insert(group.to_string(), new_keys.clone());
            }
            old
        };
        for key in old_keys.difference(&new_keys) {
            self.remove_topic_key(ctx, key).await;
        }
        for (topic, config) in entries {
            self.upsert(ctx, &topic, config).await;
        }
    }

    async fn upsert(&self, ctx: &AdapterContext, disc_topic: &DiscoveryTopic, config: DiscoveryConfig) {
        if self.config.skips(&config) {
            debug!(
                unique_id = %config.unique_id,
                "skipping an MQTT entity another integration already covers"
            );
            return;
        }
        let legacy = self.config.emit_legacy_schemas;
        let unique_id = config.unique_id.clone();
        let topic_key = disc_topic.topic_key();
        let desired_path = config.derive_thing_path(&self.config.owned_prefix, disc_topic);
        let (emitted, accepted) = schemas::schemas_for_config(&config, legacy);
        let new_topics = config.subscribed_topics();

        let (thing_id, final_path, topics_to_sub, topics_to_unsub) = {
            let mut reg = self.registry.write();

            // Prevent `unique_id` takeover from a different discovery topic slot.
            if let Some(existing) = reg.by_unique_id.get(&unique_id) {
                if existing.topic_key != topic_key {
                    warn!(
                        unique_id = %unique_id,
                        owner_topic = %existing.topic_key,
                        attacker_topic = %topic_key,
                        "rejecting MQTT discovery unique_id takeover from a different topic_key"
                    );
                    return;
                }
            } else if reg.by_unique_id.len() >= self.config.max_mounted_things {
                warn!(
                    unique_id = %unique_id,
                    limit = self.config.max_mounted_things,
                    "rejecting MQTT discovery config: max_mounted_things cap reached"
                );
                return;
            }

            // Re-register changed schemas under the remembered identity, dropping stale facts.
            let refresh = |path: &Path,
                           id: ThingId,
                           old_emitted: &[SchemaName],
                           old_accepted: &[SchemaName]| {
                if emitted == old_emitted && accepted == old_accepted {
                    return Ok(id);
                }
                ctx.unmount_owned(path)?;
                ctx.register_thing(path.clone(), emitted.clone(), accepted.clone())
            };
            // Determine ThingId & Path without holding lock across awaits.
            let (thing_id, final_path, old_topics) = if let Some(existing) =
                reg.by_unique_id.get(&unique_id)
            {
                (
                    match refresh(
                        &existing.path,
                        existing.thing_id,
                        &existing.emitted,
                        &existing.accepted,
                    ) {
                        Ok(id) => id,
                        Err(err) => {
                            warn!(%err, "Could not update readings and controls for this MQTT device");
                            return;
                        }
                    },
                    existing.path.clone(),
                    existing.config.subscribed_topics(),
                )
            } else if let Some(retired) = reg.retired_by_path.remove(&desired_path) {
                reg.retired_order.retain(|p| p != &desired_path);
                if retired.unique_id == unique_id && retired.topic_key == topic_key {
                    // Same device on its original topic slot re-appeared: preserve stable ThingId.
                    match refresh(
                        &desired_path,
                        retired.thing_id,
                        &retired.emitted,
                        &retired.accepted,
                    ) {
                        Ok(id) => (id, desired_path.clone(), Vec::new()),
                        Err(err) => {
                            warn!(%err, "Could not update readings and controls for the returning MQTT device");
                            return;
                        }
                    }
                } else if retired.unique_id == unique_id {
                    // Different topic_key trying to steal a retired unique_id: restore tombstone and reject.
                    reg.retired_by_path.insert(desired_path.clone(), retired);
                    reg.retired_order.push_back(desired_path);
                    warn!(
                        unique_id = %unique_id,
                        topic_key = %topic_key,
                        "rejecting retired MQTT unique_id takeover from a different topic_key"
                    );
                    return;
                } else {
                    // Different unique_id claiming a previously occupied path:
                    // mint a brand-new ThingId via replace_hardware (Invariant 1).
                    match ctx.replace_hardware(&desired_path).and_then(|rep| {
                        refresh(
                            &desired_path,
                            rep.new_id,
                            &retired.emitted,
                            &retired.accepted,
                        )
                    }) {
                        Ok(id) => (id, desired_path.clone(), Vec::new()),
                        Err(err) => {
                            warn!(path = %desired_path, error = %err, "failed to replace retired MQTT path");
                            return;
                        }
                    }
                }
            } else {
                match ctx.register_thing(desired_path.clone(), emitted.clone(), accepted.clone()) {
                    Ok(tid) => (tid, desired_path.clone(), Vec::new()),
                    Err(CoreError::PathAlreadyMounted(_)) => {
                        // Disambiguate colliding object_id using unique_id suffix, preserving schemas!
                        let fallback = Path::new(format!(
                            "{}-{}",
                            desired_path.as_str(),
                            crate::discovery::sanitize_segment(&unique_id)
                        ))
                        .expect("sanitized disambiguated path valid");
                        match ctx.register_thing(
                            fallback.clone(),
                            emitted.clone(),
                            accepted.clone(),
                        ) {
                            Ok(tid) => (tid, fallback, Vec::new()),
                            Err(err) => {
                                warn!(error = %err, "Could not add an MQTT device to the hub");
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        warn!(path = %desired_path, error = %err, "Could not add an MQTT device to the hub");
                        return;
                    }
                }
            };

            let mut topics_to_unsub = Vec::new();
            for old_t in &old_topics {
                if !new_topics.contains(old_t) {
                    if let Some(list) = reg.mqtt_topic_refs.get_mut(old_t) {
                        list.retain(|u| u != &unique_id);
                        if list.is_empty() {
                            reg.mqtt_topic_refs.remove(old_t);
                            topics_to_unsub.push(old_t.clone());
                        }
                    }
                }
            }

            let mut topics_to_sub = Vec::new();
            for new_t in &new_topics {
                let entry = reg.mqtt_topic_refs.entry(new_t.clone()).or_default();
                let was_empty = entry.is_empty();
                if !entry.contains(&unique_id) {
                    entry.push(unique_id.clone());
                }
                if was_empty {
                    topics_to_sub.push(new_t.clone());
                }
            }

            let (prev_avty, prev_agg, prev_cached) = reg
                .by_unique_id
                .remove(&unique_id)
                .filter(|b| b.emitted == emitted && b.accepted == accepted)
                .map(|b| (b.availability_states, b.aggregate_available, b.cached_state))
                .unwrap_or_default();

            reg.topic_key_to_unique_id
                .insert(topic_key.clone(), unique_id.clone());
            reg.thing_id_to_unique_id
                .insert(thing_id, unique_id.clone());
            reg.by_unique_id.insert(
                unique_id.clone(),
                ActiveBinding {
                    topic_key,
                    thing_id,
                    path: final_path.clone(),
                    config: config.clone(),
                    emitted,
                    accepted,
                    availability_states: prev_avty,
                    aggregate_available: prev_agg,
                    cached_state: prev_cached,
                },
            );

            (thing_id, final_path, topics_to_sub, topics_to_unsub)
        };

        for t in topics_to_unsub {
            if let Err(err) = self.transport.unsubscribe(&t).await {
                warn!(topic = %t, error = %err, "failed to unsubscribe stale MQTT topic");
            }
        }
        for t in topics_to_sub {
            if let Err(err) = self
                .transport
                .subscribe(&t, QoS::from_u8(config.qos))
                .await
            {
                warn!(topic = %t, error = %err, "failed to subscribe MQTT topic");
            }
        }

        let (traits, _) = codec::trait_schemas(&config);
        let mounted_payload = json!({
            "unique_id": unique_id,
            "component": config.component,
            "name": config.name,
            "device_class": config.device_class,
            "unit_of_measurement": config.unit_of_measurement,
            "device": config.device,
            "origin": config.origin,
            "state_topic": config.state_topic,
            "command_topic": config.command_topic,
            "traits": traits.iter().map(SchemaName::as_str).collect::<Vec<_>>(),
            "critical": config.component.is_critical(),
        });
        let event = Event::fact(
            thing_id,
            final_path,
            schemas::mqtt_thing_mounted(),
            mounted_payload,
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        if let Err(err) = ctx.emit(event) {
            warn!(error = %err, "Could not announce a new MQTT device");
        }
    }

    async fn remove_topic_key(&self, ctx: &AdapterContext, topic_key: &str) {
        let removed = {
            let mut reg = self.registry.write();
            let Some(unique_id) = reg.topic_key_to_unique_id.remove(topic_key) else {
                return;
            };
            let Some(binding) = reg.by_unique_id.remove(&unique_id) else {
                return;
            };
            reg.thing_id_to_unique_id.remove(&binding.thing_id);
            let max_retired = self.config.max_retired_paths.max(1);
            if !reg.retired_by_path.contains_key(&binding.path) {
                while reg.retired_by_path.len() >= max_retired {
                    if let Some(oldest) = reg.retired_order.pop_front() {
                        reg.retired_by_path.remove(&oldest);
                    } else {
                        break;
                    }
                }
                reg.retired_order.push_back(binding.path.clone());
            }
            reg.retired_by_path.insert(
                binding.path.clone(),
                RetiredMount {
                    emitted: binding.emitted.clone(),
                    accepted: binding.accepted.clone(),
                    unique_id: unique_id.clone(),
                    topic_key: binding.topic_key.clone(),
                    thing_id: binding.thing_id,
                },
            );

            let mut topics_to_unsub = Vec::new();
            for t in binding.config.subscribed_topics() {
                if let Some(list) = reg.mqtt_topic_refs.get_mut(&t) {
                    list.retain(|u| u != &unique_id);
                    if list.is_empty() {
                        reg.mqtt_topic_refs.remove(&t);
                        topics_to_unsub.push(t);
                    }
                }
            }

            (binding, topics_to_unsub)
        };

        let (binding, topics_to_unsub) = removed;
        for t in topics_to_unsub {
            let _ = self.transport.unsubscribe(&t).await;
        }

        let avty_event = Event::fact(
            binding.thing_id,
            binding.path.clone(),
            schemas::availability(),
            json!({
                "status": AvailabilityStatus::Down,
                "reason": "config_removed",
                "unique_id": binding.config.unique_id,
            }),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = ctx.emit(avty_event);

        let unmount_event = Event::fact(
            binding.thing_id,
            binding.path,
            schemas::mqtt_thing_unmounted(),
            json!({
                "unique_id": binding.config.unique_id,
                "component": binding.config.component,
                "topic_key": binding.topic_key,
            }),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        let _ = ctx.emit(unmount_event);
    }

    fn handle_data_publish(&self, ctx: &AdapterContext, msg: &MqttMessage) {
        let raw_text = match msg.payload_str() {
            Ok(s) => s.to_string(),
            Err(_) => return,
        };
        let legacy = self.config.emit_legacy_schemas;

        let events_to_emit: Vec<Event> = {
            let mut reg = self.registry.write();
            let Some(uids) = reg.mqtt_topic_refs.get(&msg.topic).cloned() else {
                return;
            };

            let mut out = Vec::new();
            for uid in uids {
                let Some(binding) = reg.by_unique_id.get_mut(&uid) else {
                    continue;
                };

                // 1. Availability topics.
                if let Some(online) = codec::apply_availability(
                    &binding.config,
                    &mut binding.availability_states,
                    &msg.topic,
                    &raw_text,
                ) {
                    binding.aggregate_available = Some(online);
                    out.push(Event::fact(
                        binding.thing_id,
                        binding.path.clone(),
                        schemas::availability(),
                        json!({
                            "status": if online { AvailabilityStatus::Up } else { AvailabilityStatus::Down },
                            "unique_id": binding.config.unique_id,
                            "topic": msg.topic,
                        }),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    ));
                }

                // 2. Component state topics, as legacy facts and standard traits.
                for projection in codec::decode_state(
                    &binding.config,
                    &mut binding.cached_state,
                    &msg.topic,
                    &raw_text,
                    msg.retain,
                    legacy,
                ) {
                    out.push(Event::fact(
                        binding.thing_id,
                        binding.path.clone(),
                        projection.schema,
                        projection.payload,
                        ctx.principal().clone(),
                        Origin::Adapter,
                    ));
                }
            }
            out
        };

        for ev in events_to_emit {
            if let Err(err) = ctx.emit(ev) {
                // A Critical trait on a Thing nobody has confirmed yet cannot be emitted; the
                // hub says so here, and the Thing reports once a person pins it.
                debug!(error = %err, "failed to emit normalized MQTT event");
            }
        }
    }

    /// Answers `request` with `adapter.error@1` (`ok: false`).
    fn refuse(&self, ctx: &AdapterContext, request: &Event, code: &str, message: &str) {
        let resp = Event::response_to(
            request,
            sdk::adapter_error(),
            json!({ "ok": false, "code": code, "message": message }),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(resp) {
            warn!(error = %err, "Could not answer an MQTT command");
        }
    }

    async fn handle_bus_request(&self, ctx: &AdapterContext, request: &Event) {
        let binding_info = {
            let reg = self.registry.read();
            let uid = reg.thing_id_to_unique_id.get(&request.thing_id).cloned();
            uid.and_then(|u| {
                reg.by_unique_id.get(&u).map(|b| {
                    (
                        b.config.clone(),
                        b.accepted.clone(),
                        b.cached_state.clone(),
                        b.thing_id,
                        b.path.clone(),
                    )
                })
            })
        };

        let Some((config, accepted, cache, thing_id, path)) = binding_info else {
            return;
        };

        if !accepted.contains(&request.schema) {
            let message = if config.component.is_critical() {
                format!(
                    "this {} takes only its Critical trait, not {}",
                    config.component.as_str(),
                    request.schema
                )
            } else {
                format!(
                    "this {} does not take {}",
                    config.component.as_str(),
                    request.schema
                )
            };
            self.refuse(ctx, request, "unsupported_command", &message);
            return;
        }

        if codec::is_legacy_request(&request.schema) {
            self.handle_legacy_request(ctx, request, &config).await;
            return;
        }

        let encoded =
            match codec::encode_command(&config, &cache, &request.schema, &request.payload) {
                Ok(encoded) => encoded,
                Err(err) => {
                    self.refuse(ctx, request, err.code, &err.message);
                    return;
                }
            };

        let mut published_topics = Vec::with_capacity(encoded.messages.len());
        for msg in encoded.messages {
            let topic_name = msg.topic.clone();
            if let Err(err) = self.transport.publish(msg).await {
                self.refuse(ctx, request, "disconnected", &err.to_string());
                return;
            }
            published_topics.push(topic_name);
        }

        // A Critical write is never reported as done until the device says so.
        if !config.component.is_critical() {
            for projection in encoded.optimistic {
                let fact = Event::fact(
                    thing_id,
                    path.clone(),
                    projection.schema,
                    projection.payload,
                    ctx.principal().clone(),
                    Origin::Adapter,
                );
                if let Err(err) = ctx.emit(fact) {
                    debug!(error = %err, "could not report an optimistic MQTT state");
                }
            }
        }

        let resp = Event::response_to(
            request,
            request.schema.clone(),
            json!({ "ok": true, "published_topics": published_topics }),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(resp) {
            warn!(error = %err, "Could not answer an MQTT command");
        }
    }

    /// The older MQTT-only requests, kept for non-Critical entities.
    async fn handle_legacy_request(
        &self,
        ctx: &AdapterContext,
        request: &Event,
        config: &DiscoveryConfig,
    ) {
        let Some(resp_schema) = schemas::response_schema_for_component(config.component) else {
            self.refuse(ctx, request, "unsupported_command", "no MQTT-only request here");
            return;
        };
        let respond = |payload: Value| {
            let resp = Event::response_to(
                request,
                resp_schema.clone(),
                payload,
                ctx.principal().clone(),
                Origin::Adapter,
            );
            if let Err(err) = ctx.emit(resp) {
                warn!(error = %err, "Could not answer an MQTT command");
            }
        };
        let publishes = match codec::encode_legacy_command(config, &request.payload) {
            Ok(p) => p,
            Err(reason) => {
                respond(json!({ "ok": false, "error": reason, "published_topics": [] }));
                return;
            }
        };
        let mut published_topics = Vec::with_capacity(publishes.len());
        for msg in publishes {
            let topic_name = msg.topic.clone();
            if let Err(err) = self.transport.publish(msg).await {
                respond(json!({
                    "ok": false,
                    "error": err.to_string(),
                    "published_topics": published_topics,
                }));
                return;
            }
            published_topics.push(topic_name);
        }
        respond(json!({ "ok": true, "published_topics": published_topics }));
    }
}

fn info_of(b: &ActiveBinding) -> MountedThingInfo {
    MountedThingInfo {
        unique_id: b.config.unique_id.clone(),
        thing_id: b.thing_id,
        path: b.path.clone(),
        component: b.config.component,
        name: b.config.name.clone(),
        device: b.config.device.clone(),
        available: b.aggregate_available,
    }
}

/// Parses Tasmota entities into discovery configs, dropping (and logging) any that fail.
fn parse_entities(entities: Vec<(DiscoveryTopic, Value)>) -> Vec<(DiscoveryTopic, DiscoveryConfig)> {
    entities
        .into_iter()
        .filter_map(|(topic, payload)| match DiscoveryConfig::from_value(&topic, &payload) {
            Ok(config) => Some((topic, config)),
            Err(err) => {
                warn!(topic = %topic.topic_key(), error = %err, "ignoring an invalid Tasmota entity");
                None
            }
        })
        .collect()
}
#[async_trait]
impl Adapter for MqttAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        for schema in schemas::all_mqtt_schemas() {
            let name = schema.name.clone();
            if let Err(err) = ctx.register_schema(schema) {
                // A shared standard trait may already be held by the hub, as another
                // integration (or the hub itself) registered it; this adapter uses that one.
                if schemas::is_shared(&name) {
                    warn!(schema = %name, error = %err, "using the hub's own definition of a shared trait");
                } else {
                    return Err(err);
                }
            }
        }

        // Register the root MQTT bridge Thing at owned_prefix if not already mounted. It
        // carries the broker connection's health (`adapter.health@1`), because the task keeps
        // running (and reconnecting) while the broker is unreachable.
        let health_thing = bridge_thing(&ctx, &self.config.owned_prefix);
        let mut link = LinkHealth::default();

        let prefix_glob = PathGlob::new(format!("{}/**", self.config.owned_prefix.as_str()))?;
        let bus_sub = ctx.subscribe(
            RouteFilter::new(GrantTarget::PathGlob(prefix_glob), SchemaPattern::Any)
                .with_retained(false),
            DeliveryClass::Reliable { capacity: 256 },
        );

        if let Err(err) = self.subscribe_discovery_topics().await {
            // The transport reports why (an unreachable broker, a TLS setup that cannot be
            // built) as a disconnect; discovery is subscribed again once it connects.
            warn!(error = %err, "could not subscribe to MQTT discovery yet");
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_mqtt = self.transport.next_event() => {
                    let Some(ev) = maybe_mqtt else {
                        break;
                    };
                    match ev {
                        MqttTransportEvent::Connected => {
                            let _ = self.subscribe_discovery_topics().await;
                            self.resubscribe_active_topics().await;
                            if let Some(payload) = link.connected(&self.config.name) {
                                self.publish_health(&ctx, health_thing, payload);
                            }
                        }
                        MqttTransportEvent::Disconnected { reason } => {
                            if let Some(payload) = link.disconnected(&self.config.name, &reason) {
                                debug!(reason = %reason, "MQTT broker connection lost");
                                self.publish_health(&ctx, health_thing, payload);
                            }
                        }
                        MqttTransportEvent::Message(msg) => {
                            self.handle_mqtt_message(&ctx, msg).await;
                        }
                    }
                }
                maybe_delivery = bus_sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    if matches!(delivery.event.kind, EventKind::Request { .. }) {
                        self.handle_bus_request(&ctx, &delivery.event).await;
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }

        Ok(())
    }
}

/// The broker connection as last reported: what the hub shows for this integration.
///
/// Reports only changes, so a broker that stays unreachable (the transport retries every
/// half second) is reported once.
#[derive(Debug, Default)]
struct LinkHealth {
    last: Option<Value>,
}

impl LinkHealth {
    fn connected(&mut self, adapter: &str) -> Option<Value> {
        self.record(json!({"adapter": adapter, "status": "running"}))
    }

    fn disconnected(&mut self, adapter: &str, reason: &str) -> Option<Value> {
        let reason: String = reason.chars().filter(|c| !c.is_control()).take(300).collect();
        self.record(json!({"adapter": adapter, "status": "disconnected", "reason": reason}))
    }

    fn record(&mut self, payload: Value) -> Option<Value> {
        if self.last.as_ref() == Some(&payload) {
            return None;
        }
        self.last = Some(payload.clone());
        Some(payload)
    }
}

/// The bridge Thing at `owned_prefix`: mounted now, or found again after a restart.
fn bridge_thing(ctx: &AdapterContext, owned_prefix: &Path) -> Option<ThingId> {
    match ctx.register_thing(owned_prefix.clone(), vec![SchemaName::adapter_health()], Vec::new()) {
        Ok(thing_id) => Some(thing_id),
        Err(CoreError::PathAlreadyMounted(_)) => {
            let token = ctx
                .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 30)
                .ok()?;
            ctx.open_session(&token).ok()?.resolve_path(owned_prefix)
        }
        Err(err) => {
            debug!(error = %err, "could not mount the MQTT bridge Thing");
            None
        }
    }
}
