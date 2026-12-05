//! `MqttAdapter`: bridges an MQTT broker (with Home Assistant MQTT Discovery)
//! onto the Totem EventBus using only the public `totem-core` adapter API.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::watch;
use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SandboxCapability, SchemaName, SchemaPattern, SubscriberClass,
    ThingId,
};
use tracing::{debug, warn};

use crate::discovery::{
    AvailabilityMode, DeviceMetadata, DiscoveryComponent, DiscoveryConfig, DiscoveryTopic,
};
use crate::schemas;
use crate::template::evaluate_value_template;
use crate::transport::{MqttMessage, MqttTransport, MqttTransportEvent, QoS};

/// Default maximum number of concurrently mounted MQTT-discovered Things.
pub const DEFAULT_MAX_MOUNTED_THINGS: usize = 2048;

/// Default maximum number of retired path tombstones retained in memory.
pub const DEFAULT_MAX_RETIRED_PATHS: usize = 2048;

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
}

impl Default for MqttAdapterConfig {
    fn default() -> Self {
        Self {
            name: "totem-adapter-mqtt".to_string(),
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
        }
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

struct ActiveBinding {
    topic_key: String,
    thing_id: ThingId,
    path: Path,
    config: DiscoveryConfig,
    /// Latest per-topic availability truth value (`topic -> online`).
    availability_states: BTreeMap<String, bool>,
    /// Last computed aggregate availability.
    aggregate_available: Option<bool>,
    /// Last known component state fields for multi-topic components (light, cover, climate, fan).
    cached_state: Map<String, Value>,
}

struct RetiredMount {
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
    /// `ThingId` -> `unique_id` (for routing inbound Totem requests).
    thing_id_to_unique_id: HashMap<ThingId, String>,
    /// MQTT state/availability topic -> list of subscribed `unique_id`s.
    mqtt_topic_refs: HashMap<String, Vec<String>>,
    /// Previously mounted paths retained in bounded memory so remounting the same
    /// `(unique_id, topic_key)` keeps its stable `ThingId`, while a different `unique_id`
    /// triggers `replace_hardware`.
    retired_by_path: HashMap<Path, RetiredMount>,
    retired_order: VecDeque<Path>,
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

        let schemas_accepted = vec![
            schemas::light_command_request(),
            schemas::switch_command_request(),
            schemas::cover_command_request(),
            schemas::lock_command_request(),
            schemas::climate_command_request(),
            schemas::button_command_request(),
            schemas::fan_command_request(),
        ];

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
            .map(|b| MountedThingInfo {
                unique_id: b.config.unique_id.clone(),
                thing_id: b.thing_id,
                path: b.path.clone(),
                component: b.config.component,
                name: b.config.name.clone(),
                device: b.config.device.clone(),
                available: b.aggregate_available,
            })
            .collect()
    }

    /// Looks up a currently mounted MQTT Thing by its stable `unique_id`.
    pub fn thing_by_unique_id(&self, unique_id: &str) -> Option<MountedThingInfo> {
        self.registry
            .read()
            .by_unique_id
            .get(unique_id)
            .map(|b| MountedThingInfo {
                unique_id: b.config.unique_id.clone(),
                thing_id: b.thing_id,
                path: b.path.clone(),
                component: b.config.component,
                name: b.config.name.clone(),
                device: b.config.device.clone(),
                available: b.aggregate_available,
            })
    }

    async fn subscribe_discovery_topics(&self) -> Result<(), CoreError> {
        let prefix = self.config.discovery_prefix.trim_matches('/');
        let f4 = format!("{prefix}/+/+/config");
        let f5 = format!("{prefix}/+/+/+/config");
        self.transport
            .subscribe(&f4, QoS::AtLeastOnce)
            .await
            .map_err(|e| CoreError::Adapter(e.to_string()))?;
        self.transport
            .subscribe(&f5, QoS::AtLeastOnce)
            .await
            .map_err(|e| CoreError::Adapter(e.to_string()))?;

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
        if let Some(disc_topic) = DiscoveryTopic::parse(&msg.topic, &self.config.discovery_prefix) {
            if msg.payload.is_empty() {
                self.handle_discovery_removal(ctx, &disc_topic).await;
            } else {
                self.handle_discovery_upsert(ctx, &disc_topic, &msg.payload)
                    .await;
            }
            return;
        }

        self.handle_data_publish(ctx, &msg);
    }

    async fn handle_discovery_upsert(
        &self,
        ctx: &AdapterContext,
        disc_topic: &DiscoveryTopic,
        payload: &[u8],
    ) {
        let config = match DiscoveryConfig::parse_json(disc_topic, payload) {
            Ok(c) => c,
            Err(err) => {
                warn!(topic = %disc_topic.topic_key(), error = %err, "ignoring invalid MQTT discovery config");
                return;
            }
        };

        let unique_id = config.unique_id.clone();
        let topic_key = disc_topic.topic_key();
        let desired_path = config.derive_thing_path(&self.config.owned_prefix, disc_topic);
        let (emitted, accepted) = schemas::schemas_for_component(config.component);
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

            // Determine ThingId & Path without holding lock across awaits.
            let (thing_id, final_path, old_topics) =
                if let Some(existing) = reg.by_unique_id.get(&unique_id) {
                    (
                        existing.thing_id,
                        existing.path.clone(),
                        existing.config.subscribed_topics(),
                    )
                } else if let Some(retired) = reg.retired_by_path.remove(&desired_path) {
                    reg.retired_order.retain(|p| p != &desired_path);
                    if retired.unique_id == unique_id && retired.topic_key == topic_key {
                        // Same device on its original topic slot re-appeared: preserve stable ThingId.
                        (retired.thing_id, desired_path.clone(), Vec::new())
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
                        match ctx.replace_hardware(&desired_path) {
                            Ok(rep) => (rep.new_id, desired_path.clone(), Vec::new()),
                            Err(err) => {
                                warn!(path = %desired_path, error = %err, "failed to replace retired MQTT path");
                                return;
                            }
                        }
                    }
                } else {
                    match ctx.register_thing(desired_path.clone(), emitted.clone(), accepted.clone())
                    {
                        Ok(tid) => (tid, desired_path.clone(), Vec::new()),
                        Err(CoreError::PathAlreadyMounted(_)) => {
                            // Disambiguate colliding object_id using unique_id suffix, preserving schemas!
                            let fallback = Path::new(format!(
                                "{}-{}",
                                desired_path.as_str(),
                                crate::discovery::sanitize_segment(&unique_id)
                            ))
                            .expect("sanitized disambiguated path valid");
                            match ctx.register_thing(fallback.clone(), emitted, accepted) {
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

        let mounted_payload = json!({
            "unique_id": unique_id,
            "component": config.component,
            "name": config.name,
            "device_class": config.device_class,
            "unit_of_measurement": config.unit_of_measurement,
            "device": config.device,
            "state_topic": config.state_topic,
            "command_topic": config.command_topic,
        });
        let event = Event::fact(
            thing_id,
            final_path,
            schemas::mqtt_thing_mounted(),
            mounted_payload,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(event) {
            warn!(error = %err, "Could not announce a new MQTT device");
        }
    }

    async fn handle_discovery_removal(&self, ctx: &AdapterContext, disc_topic: &DiscoveryTopic) {
        let topic_key = disc_topic.topic_key();
        let removed = {
            let mut reg = self.registry.write();
            let Some(unique_id) = reg.topic_key_to_unique_id.remove(&topic_key) else {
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
                "status": "offline",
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

                // 1. Check availability topics.
                if let Some(ev) = evaluate_availability(binding, &msg.topic, &raw_text, ctx) {
                    out.push(ev);
                }

                // 2. Check component state topics.
                if let Some(ev) =
                    evaluate_component_state(binding, &msg.topic, &raw_text, msg.retain, ctx)
                {
                    out.push(ev);
                }
            }
            out
        };

        for ev in events_to_emit {
            if let Err(err) = ctx.emit(ev) {
                debug!(error = %err, "failed to emit normalized MQTT event");
            }
        }
    }

    async fn handle_bus_request(&self, ctx: &AdapterContext, request: &Event) {
        let binding_info = {
            let reg = self.registry.read();
            let uid = reg.thing_id_to_unique_id.get(&request.thing_id).cloned();
            uid.and_then(|u| {
                reg.by_unique_id
                    .get(&u)
                    .map(|b| (b.config.clone(), b.path.clone()))
            })
        };

        let Some((config, _path)) = binding_info else {
            return;
        };

        let publishes = match translate_request_to_mqtt(&config, request) {
            Ok(p) => p,
            Err(reason) => {
                if let Some(resp_schema) = schemas::response_schema_for_component(config.component)
                {
                    let resp = Event::response_to(
                        request,
                        resp_schema,
                        json!({
                            "ok": false,
                            "error": reason,
                            "published_topics": [],
                        }),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    let _ = ctx.emit(resp);
                }
                return;
            }
        };

        let mut published_topics = Vec::with_capacity(publishes.len());
        for msg in publishes {
            let topic_name = msg.topic.clone();
            if let Err(err) = self.transport.publish(msg).await {
                if let Some(resp_schema) = schemas::response_schema_for_component(config.component)
                {
                    let resp = Event::response_to(
                        request,
                        resp_schema,
                        json!({
                            "ok": false,
                            "error": err.to_string(),
                            "published_topics": published_topics,
                        }),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    let _ = ctx.emit(resp);
                }
                return;
            }
            published_topics.push(topic_name);
        }

        if let Some(resp_schema) = schemas::response_schema_for_component(config.component) {
            let resp = Event::response_to(
                request,
                resp_schema,
                json!({
                    "ok": true,
                    "published_topics": published_topics,
                }),
                ctx.principal().clone(),
                Origin::Adapter,
            );
            if let Err(err) = ctx.emit(resp) {
                warn!(error = %err, "Could not answer an MQTT command");
            }
        }
    }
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
            ctx.register_schema(schema)?;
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

        self.subscribe_discovery_topics().await?;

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

fn evaluate_availability(
    binding: &mut ActiveBinding,
    topic: &str,
    raw_text: &str,
    ctx: &AdapterContext,
) -> Option<Event> {
    let mut matched_latest: Option<bool> = None;
    for entry in &binding.config.availability {
        if entry.topic != topic {
            continue;
        }
        let extracted = match &entry.value_template {
            Some(tpl) => match evaluate_value_template(tpl, raw_text) {
                Ok(Value::String(s)) => s,
                Ok(other) => other.to_string(),
                Err(_) => raw_text.to_string(),
            },
            None => raw_text.to_string(),
        };
        let is_online = if extracted == entry.payload_available {
            Some(true)
        } else if extracted == entry.payload_not_available {
            Some(false)
        } else {
            None
        };
        if let Some(online) = is_online {
            binding
                .availability_states
                .insert(entry.topic.clone(), online);
            matched_latest = Some(online);
        }
    }

    let latest = matched_latest?;
    let aggregate = match binding.config.availability_mode {
        AvailabilityMode::Latest => latest,
        AvailabilityMode::All => binding
            .config
            .availability
            .iter()
            .all(|e| binding.availability_states.get(&e.topic).copied() == Some(true)),
        AvailabilityMode::Any => binding
            .config
            .availability
            .iter()
            .any(|e| binding.availability_states.get(&e.topic).copied() == Some(true)),
    };

    binding.aggregate_available = Some(aggregate);
    Some(Event::fact(
        binding.thing_id,
        binding.path.clone(),
        schemas::availability(),
        json!({
            "status": if aggregate { "online" } else { "offline" },
            "unique_id": binding.config.unique_id,
            "topic": topic,
        }),
        ctx.principal().clone(),
        Origin::Adapter,
    ))
}

fn evaluate_component_state(
    binding: &mut ActiveBinding,
    topic: &str,
    raw_text: &str,
    retained: bool,
    ctx: &AdapterContext,
) -> Option<Event> {
    match binding.config.component {
        DiscoveryComponent::Light => evaluate_light_state(binding, topic, raw_text, retained, ctx),
        DiscoveryComponent::Switch => {
            if binding.config.state_topic.as_deref() != Some(topic) {
                return None;
            }
            let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
            let on_token = binding
                .config
                .state_on
                .as_deref()
                .unwrap_or(&binding.config.payload_on);
            let on = value_matches_token(&val, on_token);
            Some(Event::fact(
                binding.thing_id,
                binding.path.clone(),
                schemas::switch_state(),
                json!({
                    "on": on,
                    "raw": val,
                    "retained": retained,
                }),
                ctx.principal().clone(),
                Origin::Adapter,
            ))
        }
        DiscoveryComponent::Sensor => {
            if binding.config.state_topic.as_deref() != Some(topic) {
                return None;
            }
            let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
            let normalized = coerce_sensor_value(val);
            let mut payload = json!({
                "value": normalized,
                "retained": retained,
            });
            if let Some(unit) = &binding.config.unit_of_measurement {
                payload["unit"] = json!(unit);
            }
            if let Some(dc) = &binding.config.device_class {
                payload["device_class"] = json!(dc);
            }
            Some(Event::fact(
                binding.thing_id,
                binding.path.clone(),
                schemas::sensor_reading(),
                payload,
                ctx.principal().clone(),
                Origin::Adapter,
            ))
        }
        DiscoveryComponent::BinarySensor => {
            if binding.config.state_topic.as_deref() != Some(topic) {
                return None;
            }
            let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
            let active = value_matches_token(&val, &binding.config.payload_on);
            let mut payload = json!({
                "active": active,
                "raw": val,
                "retained": retained,
            });
            if let Some(dc) = &binding.config.device_class {
                payload["device_class"] = json!(dc);
            }
            Some(Event::fact(
                binding.thing_id,
                binding.path.clone(),
                schemas::binary_sensor_state(),
                payload,
                ctx.principal().clone(),
                Origin::Adapter,
            ))
        }
        DiscoveryComponent::Cover => evaluate_cover_state(binding, topic, raw_text, retained, ctx),
        DiscoveryComponent::Lock => {
            if binding.config.state_topic.as_deref() != Some(topic) {
                return None;
            }
            let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
            let locked = value_matches_token(&val, &binding.config.state_locked);
            let state_str = if locked {
                "locked"
            } else if value_matches_token(&val, &binding.config.state_unlocked) {
                "unlocked"
            } else {
                "unknown"
            };
            Some(Event::fact(
                binding.thing_id,
                binding.path.clone(),
                schemas::lock_state(),
                json!({
                    "locked": locked,
                    "state": state_str,
                    "raw": val,
                    "retained": retained,
                }),
                ctx.principal().clone(),
                Origin::Adapter,
            ))
        }
        DiscoveryComponent::Climate => {
            evaluate_climate_state(binding, topic, raw_text, retained, ctx)
        }
        DiscoveryComponent::Button => {
            if binding.config.state_topic.as_deref() != Some(topic) {
                return None;
            }
            let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
            Some(Event::fact(
                binding.thing_id,
                binding.path.clone(),
                schemas::button_event(),
                json!({
                    "pressed": true,
                    "payload": val,
                    "retained": retained,
                }),
                ctx.principal().clone(),
                Origin::Adapter,
            ))
        }
        DiscoveryComponent::Fan => evaluate_fan_state(binding, topic, raw_text, retained, ctx),
    }
}

fn evaluate_light_state(
    binding: &mut ActiveBinding,
    topic: &str,
    raw_text: &str,
    retained: bool,
    ctx: &AdapterContext,
) -> Option<Event> {
    let mut updated = false;

    if binding.config.state_topic.as_deref() == Some(topic) {
        if binding.config.light_schema == "json" {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw_text) {
                if let Some(st) = obj.get("state") {
                    let on = value_matches_token(st, &binding.config.payload_on);
                    binding.cached_state.insert("on".to_string(), json!(on));
                }
                if let Some(bri) = obj.get("brightness").and_then(Value::as_f64) {
                    let pct =
                        ((bri / binding.config.brightness_scale as f64) * 100.0).round() as u64;
                    binding
                        .cached_state
                        .insert("brightness".to_string(), json!(bri));
                    binding
                        .cached_state
                        .insert("brightness_pct".to_string(), json!(pct.min(100)));
                }
                if let Some(ct) = obj.get("color_temp") {
                    binding
                        .cached_state
                        .insert("color_temp".to_string(), ct.clone());
                }
                if let Some(color) = obj.get("color") {
                    binding
                        .cached_state
                        .insert("color".to_string(), color.clone());
                }
                updated = true;
            }
        } else {
            let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
            let on = value_matches_token(&val, &binding.config.payload_on);
            binding.cached_state.insert("on".to_string(), json!(on));
            updated = true;
        }
    }

    if binding.config.brightness_state_topic.as_deref() == Some(topic) {
        let val = extract_or_raw(binding.config.brightness_value_template.as_deref(), raw_text);
        if let Some(bri) = val
            .as_f64()
            .or_else(|| val.as_str().and_then(|s| s.parse::<f64>().ok()))
        {
            let pct = ((bri / binding.config.brightness_scale as f64) * 100.0).round() as u64;
            binding
                .cached_state
                .insert("brightness".to_string(), json!(bri));
            binding
                .cached_state
                .insert("brightness_pct".to_string(), json!(pct.min(100)));
            updated = true;
        }
    }

    if binding.config.rgb_state_topic.as_deref() == Some(topic) {
        let parts: Vec<u8> = raw_text
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        if parts.len() == 3 {
            binding.cached_state.insert("rgb".to_string(), json!(parts));
            updated = true;
        }
    }

    if binding.config.color_temp_state_topic.as_deref() == Some(topic) {
        if let Ok(ct) = raw_text.trim().parse::<u32>() {
            binding
                .cached_state
                .insert("color_temp".to_string(), json!(ct));
            updated = true;
        }
    }

    if !updated {
        return None;
    }

    let mut payload = binding.cached_state.clone();
    payload.entry("on".to_string()).or_insert(json!(false));
    payload.insert("retained".to_string(), json!(retained));

    Some(Event::fact(
        binding.thing_id,
        binding.path.clone(),
        schemas::light_state(),
        Value::Object(payload),
        ctx.principal().clone(),
        Origin::Adapter,
    ))
}

fn evaluate_cover_state(
    binding: &mut ActiveBinding,
    topic: &str,
    raw_text: &str,
    retained: bool,
    ctx: &AdapterContext,
) -> Option<Event> {
    let mut updated = false;
    if binding.config.state_topic.as_deref() == Some(topic) {
        let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
        let state = if value_matches_token(&val, &binding.config.state_open) {
            "open".to_string()
        } else if value_matches_token(&val, &binding.config.state_closed) {
            "closed".to_string()
        } else {
            value_to_plain_string(&val)
        };
        binding
            .cached_state
            .insert("state".to_string(), json!(state));
        updated = true;
    }
    if binding.config.position_topic.as_deref() == Some(topic) {
        let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
        if let Some(pos) = val
            .as_u64()
            .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        {
            binding
                .cached_state
                .insert("position".to_string(), json!(pos.min(100)));
            binding
                .cached_state
                .entry("state".to_string())
                .or_insert_with(|| json!(if pos > 0 { "open" } else { "closed" }));
            updated = true;
        }
    }
    if !updated {
        return None;
    }
    let mut payload = binding.cached_state.clone();
    payload.insert("retained".to_string(), json!(retained));
    Some(Event::fact(
        binding.thing_id,
        binding.path.clone(),
        schemas::cover_state(),
        Value::Object(payload),
        ctx.principal().clone(),
        Origin::Adapter,
    ))
}

fn evaluate_climate_state(
    binding: &mut ActiveBinding,
    topic: &str,
    raw_text: &str,
    retained: bool,
    ctx: &AdapterContext,
) -> Option<Event> {
    let mut updated = false;
    if binding.config.current_temperature_topic.as_deref() == Some(topic) {
        let val = extract_or_raw(
            binding
                .config
                .current_temperature_template
                .as_deref()
                .or(binding.config.value_template.as_deref()),
            raw_text,
        );
        binding
            .cached_state
            .insert("current_temperature".to_string(), coerce_sensor_value(val));
        updated = true;
    }
    if binding.config.temperature_state_topic.as_deref() == Some(topic) {
        let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
        binding
            .cached_state
            .insert("target_temperature".to_string(), coerce_sensor_value(val));
        updated = true;
    }
    if binding.config.mode_state_topic.as_deref() == Some(topic) {
        let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
        binding
            .cached_state
            .insert("mode".to_string(), json!(value_to_plain_string(&val)));
        updated = true;
    }
    if !updated {
        return None;
    }
    let mut payload = binding.cached_state.clone();
    payload.insert("retained".to_string(), json!(retained));
    Some(Event::fact(
        binding.thing_id,
        binding.path.clone(),
        schemas::climate_state(),
        Value::Object(payload),
        ctx.principal().clone(),
        Origin::Adapter,
    ))
}

fn evaluate_fan_state(
    binding: &mut ActiveBinding,
    topic: &str,
    raw_text: &str,
    retained: bool,
    ctx: &AdapterContext,
) -> Option<Event> {
    let mut updated = false;
    if binding.config.state_topic.as_deref() == Some(topic) {
        let val = extract_or_raw(binding.config.value_template.as_deref(), raw_text);
        let on = value_matches_token(&val, &binding.config.payload_on);
        binding.cached_state.insert("on".to_string(), json!(on));
        updated = true;
    }
    if binding.config.percentage_state_topic.as_deref() == Some(topic) {
        let val = extract_or_raw(
            binding.config.percentage_value_template.as_deref(),
            raw_text,
        );
        if let Some(pct) = val
            .as_u64()
            .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        {
            binding
                .cached_state
                .insert("percentage".to_string(), json!(pct.min(100)));
            updated = true;
        }
    }
    if !updated {
        return None;
    }
    let mut payload = binding.cached_state.clone();
    payload.insert("retained".to_string(), json!(retained));
    Some(Event::fact(
        binding.thing_id,
        binding.path.clone(),
        schemas::fan_state(),
        Value::Object(payload),
        ctx.principal().clone(),
        Origin::Adapter,
    ))
}

fn translate_request_to_mqtt(
    config: &DiscoveryConfig,
    request: &Event,
) -> Result<Vec<MqttMessage>, String> {
    let qos = QoS::from_u8(config.qos);
    let retain = config.retain;
    let obj = request
        .payload
        .as_object()
        .ok_or_else(|| "request payload must be a JSON object".to_string())?;

    let mut msgs = Vec::new();
    match config.component {
        DiscoveryComponent::Light => {
            if config.light_schema == "json" {
                let cmd_topic = config
                    .command_topic
                    .as_ref()
                    .ok_or_else(|| "light has no command_topic".to_string())?;
                let mut cmd = Map::new();
                if let Some(on) = obj.get("on").and_then(Value::as_bool) {
                    cmd.insert(
                        "state".to_string(),
                        json!(if on {
                            &config.payload_on
                        } else {
                            &config.payload_off
                        }),
                    );
                }
                if let Some(bri) = obj.get("brightness").and_then(Value::as_u64) {
                    cmd.insert("brightness".to_string(), json!(bri));
                } else if let Some(pct) = obj.get("brightness_pct").and_then(Value::as_f64) {
                    let scaled =
                        ((pct.clamp(0.0, 100.0) / 100.0) * config.brightness_scale as f64).round()
                            as u64;
                    cmd.insert("brightness".to_string(), json!(scaled));
                }
                if let Some(ct) = obj.get("color_temp") {
                    cmd.insert("color_temp".to_string(), ct.clone());
                }
                if let Some(color) = obj.get("color") {
                    cmd.insert("color".to_string(), color.clone());
                }
                if let Some(transition) = obj.get("transition") {
                    cmd.insert("transition".to_string(), transition.clone());
                }
                let bytes = serde_json::to_vec(&Value::Object(cmd))
                    .map_err(|e| format!("failed to encode light command JSON: {e}"))?;
                msgs.push(
                    MqttMessage::new(cmd_topic.clone(), bytes)
                        .with_qos(qos)
                        .with_retain(retain),
                );
            } else {
                if let Some(on) = obj.get("on").and_then(Value::as_bool) {
                    let cmd_topic = config
                        .command_topic
                        .as_ref()
                        .ok_or_else(|| "light has no command_topic".to_string())?;
                    let body = if on {
                        &config.payload_on
                    } else {
                        &config.payload_off
                    };
                    msgs.push(
                        MqttMessage::new(cmd_topic.clone(), body.as_bytes().to_vec())
                            .with_qos(qos)
                            .with_retain(retain),
                    );
                }
                if let Some(bri_topic) = &config.brightness_command_topic {
                    if let Some(bri) = obj.get("brightness").and_then(Value::as_u64) {
                        msgs.push(
                            MqttMessage::new(bri_topic.clone(), bri.to_string().into_bytes())
                                .with_qos(qos)
                                .with_retain(retain),
                        );
                    } else if let Some(pct) = obj.get("brightness_pct").and_then(Value::as_f64) {
                        let scaled = ((pct.clamp(0.0, 100.0) / 100.0)
                            * config.brightness_scale as f64)
                            .round() as u64;
                        msgs.push(
                            MqttMessage::new(bri_topic.clone(), scaled.to_string().into_bytes())
                                .with_qos(qos)
                                .with_retain(retain),
                        );
                    }
                }
                if let (Some(rgb_topic), Some(rgb)) =
                    (&config.rgb_command_topic, obj.get("rgb").and_then(Value::as_array))
                {
                    let parts: Vec<String> = rgb
                        .iter()
                        .filter_map(Value::as_u64)
                        .map(|n| n.to_string())
                        .collect();
                    if parts.len() == 3 {
                        msgs.push(
                            MqttMessage::new(rgb_topic.clone(), parts.join(",").into_bytes())
                                .with_qos(qos)
                                .with_retain(retain),
                        );
                    }
                }
                if let (Some(ct_topic), Some(ct)) = (
                    &config.color_temp_command_topic,
                    obj.get("color_temp").and_then(Value::as_u64),
                ) {
                    msgs.push(
                        MqttMessage::new(ct_topic.clone(), ct.to_string().into_bytes())
                            .with_qos(qos)
                            .with_retain(retain),
                    );
                }
            }
        }
        DiscoveryComponent::Switch => {
            let cmd_topic = config
                .command_topic
                .as_ref()
                .ok_or_else(|| "switch has no command_topic".to_string())?;
            let on = obj
                .get("on")
                .and_then(Value::as_bool)
                .ok_or_else(|| "switch command requires boolean 'on'".to_string())?;
            let body = if on {
                &config.payload_on
            } else {
                &config.payload_off
            };
            msgs.push(
                MqttMessage::new(cmd_topic.clone(), body.as_bytes().to_vec())
                    .with_qos(qos)
                    .with_retain(retain),
            );
        }
        DiscoveryComponent::Cover => {
            if let Some(action) = obj.get("action").and_then(Value::as_str) {
                let cmd_topic = config
                    .command_topic
                    .as_ref()
                    .ok_or_else(|| "cover has no command_topic".to_string())?;
                let body = match action {
                    "open" => &config.payload_open,
                    "close" => &config.payload_close,
                    "stop" => &config.payload_stop,
                    other => return Err(format!("unsupported cover action '{other}'")),
                };
                msgs.push(
                    MqttMessage::new(cmd_topic.clone(), body.as_bytes().to_vec())
                        .with_qos(qos)
                        .with_retain(retain),
                );
            }
            if let Some(pos) = obj.get("position").and_then(Value::as_u64) {
                let pos_topic = config
                    .set_position_topic
                    .as_ref()
                    .ok_or_else(|| "cover has no set_position_topic".to_string())?;
                msgs.push(
                    MqttMessage::new(pos_topic.clone(), pos.min(100).to_string().into_bytes())
                        .with_qos(qos)
                        .with_retain(retain),
                );
            }
        }
        DiscoveryComponent::Lock => {
            let cmd_topic = config
                .command_topic
                .as_ref()
                .ok_or_else(|| "lock has no command_topic".to_string())?;
            let action = obj
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| "lock command requires 'action' ('lock' or 'unlock')".to_string())?;
            let body = match action {
                "lock" => &config.payload_lock,
                "unlock" => &config.payload_unlock,
                other => return Err(format!("unsupported lock action '{other}'")),
            };
            msgs.push(
                MqttMessage::new(cmd_topic.clone(), body.as_bytes().to_vec())
                    .with_qos(qos)
                    .with_retain(retain),
            );
        }
        DiscoveryComponent::Climate => {
            if let Some(mode) = obj.get("mode").and_then(Value::as_str) {
                let topic = config
                    .mode_command_topic
                    .as_ref()
                    .ok_or_else(|| "climate has no mode_command_topic".to_string())?;
                msgs.push(
                    MqttMessage::new(topic.clone(), mode.as_bytes().to_vec())
                        .with_qos(qos)
                        .with_retain(retain),
                );
            }
            if let Some(temp) = obj.get("target_temperature").and_then(Value::as_f64) {
                let topic = config
                    .temperature_command_topic
                    .as_ref()
                    .ok_or_else(|| "climate has no temperature_command_topic".to_string())?;
                msgs.push(
                    MqttMessage::new(topic.clone(), temp.to_string().into_bytes())
                        .with_qos(qos)
                        .with_retain(retain),
                );
            }
        }
        DiscoveryComponent::Button => {
            let cmd_topic = config
                .command_topic
                .as_ref()
                .ok_or_else(|| "button has no command_topic".to_string())?;
            msgs.push(
                MqttMessage::new(cmd_topic.clone(), config.payload_press.as_bytes().to_vec())
                    .with_qos(qos)
                    .with_retain(retain),
            );
        }
        DiscoveryComponent::Fan => {
            if let Some(on) = obj.get("on").and_then(Value::as_bool) {
                let cmd_topic = config
                    .command_topic
                    .as_ref()
                    .ok_or_else(|| "fan has no command_topic".to_string())?;
                let body = if on {
                    &config.payload_on
                } else {
                    &config.payload_off
                };
                msgs.push(
                    MqttMessage::new(cmd_topic.clone(), body.as_bytes().to_vec())
                        .with_qos(qos)
                        .with_retain(retain),
                );
            }
            if let Some(pct) = obj.get("percentage").and_then(Value::as_u64) {
                let pct_topic = config
                    .percentage_command_topic
                    .as_ref()
                    .ok_or_else(|| "fan has no percentage_command_topic".to_string())?;
                msgs.push(
                    MqttMessage::new(pct_topic.clone(), pct.min(100).to_string().into_bytes())
                        .with_qos(qos)
                        .with_retain(retain),
                );
            }
        }
        DiscoveryComponent::Sensor | DiscoveryComponent::BinarySensor => {
            return Err("read-only sensor does not accept commands".to_string());
        }
    }

    if msgs.is_empty() {
        return Err("command request contained no actionable fields".to_string());
    }
    Ok(msgs)
}

fn extract_or_raw(template: Option<&str>, raw_text: &str) -> Value {
    match template {
        Some(tpl) => evaluate_value_template(tpl, raw_text)
            .unwrap_or_else(|_| Value::String(raw_text.to_string())),
        None => Value::String(raw_text.to_string()),
    }
}

fn coerce_sensor_value(val: Value) -> Value {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                Value::Number(i.into())
            } else if let Ok(f) = trimmed.parse::<f64>() {
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or(Value::String(s))
            } else {
                Value::String(s)
            }
        }
        other => other,
    }
}

fn value_matches_token(val: &Value, expected: &str) -> bool {
    match val {
        Value::String(s) => s.trim().eq_ignore_ascii_case(expected.trim()),
        Value::Bool(b) => {
            (*b && matches!(expected.to_ascii_lowercase().as_str(), "on" | "true" | "1"))
                || (!*b
                    && matches!(
                        expected.to_ascii_lowercase().as_str(),
                        "off" | "false" | "0"
                    ))
        }
        Value::Number(n) => n.to_string() == expected.trim(),
        _ => false,
    }
}

fn value_to_plain_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
