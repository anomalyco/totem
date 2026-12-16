//! `HomeKitBridgeAdapter`: Apple HomeKit HAP-IP Bridge implemented strictly as
//! a Wrath `Adapter` consuming ONLY `wrath-core`'s public API.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind,
    RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern, SecretMode, SubscriberClass,
};

use crate::mapper::{is_critical_rule, ProjectionRegistry};
use crate::mdns::{bind_hap_listener, Advertiser, InMemoryAdvertiser};
use crate::server::{serve_hap_listener, BridgeOwner, Command, HomeKitBridgeConfig};
use crate::store::PairingStore;

/// Apple HomeKit HAP-IP Bridge implementing `wrath_adapter_sdk::wrath_core::Adapter`.
///
/// Holds all cryptographic pairing state and persisted `ThingId -> AID` assignments
/// in its adapter-owned `PairingStore` (zero secrets in `wrath-core`) and exposes
/// Wrath Things dynamically via `AdapterContext` + `PrincipalSession`.
pub struct HomeKitBridgeAdapter {
    manifest: AdapterManifest,
    config: HomeKitBridgeConfig,
    bind_addr: SocketAddr,
    prebound_listener: Mutex<Option<TcpListener>>,
    store: Arc<dyn PairingStore>,
    advertiser: Arc<dyn Advertiser>,
    registry: ProjectionRegistry,
    bound_addr_tx: watch::Sender<Option<SocketAddr>>,
    bound_addr_rx: watch::Receiver<Option<SocketAddr>>,
}

impl HomeKitBridgeConfig {
    /// Apply the same policy to scoped grants and the hub's per-device pins.
    pub fn critical_request_effect(&self) -> GrantEffect {
        if self.allow_critical_control {
            GrantEffect::Allow
        } else {
            GrantEffect::Ask
        }
    }
}

impl HomeKitBridgeAdapter {
    /// Creates a new `HomeKitBridgeAdapter` using the provided pairing store and advertiser.
    pub fn new(
        bind_addr: SocketAddr,
        config: HomeKitBridgeConfig,
        store: Arc<dyn PairingStore>,
        advertiser: Arc<dyn Advertiser>,
    ) -> Self {
        let manifest = Self::base_manifest(&config.scope);
        let (bound_addr_tx, bound_addr_rx) = watch::channel(None);
        Self {
            manifest,
            config,
            bind_addr,
            prebound_listener: Mutex::new(None),
            store,
            advertiser,
            registry: ProjectionRegistry::empty(),
            bound_addr_tx,
            bound_addr_rx,
        }
        .with_projection_registry(ProjectionRegistry::with_builtins())
    }

    /// Creates a `HomeKitBridgeAdapter` bound to a pre-bound `TcpListener` (ideal for port-0 tests).
    pub fn with_listener(
        listener: TcpListener,
        config: HomeKitBridgeConfig,
        store: Arc<dyn PairingStore>,
        advertiser: Arc<dyn Advertiser>,
    ) -> Result<Self, std::io::Error> {
        let local_addr = listener.local_addr()?;
        let mut adapter = Self::new(local_addr, config, store, advertiser);
        adapter.prebound_listener = Mutex::new(Some(listener));
        let _ = adapter.bound_addr_tx.send(Some(local_addr));
        Ok(adapter)
    }

    /// Convenience constructor with an `InMemoryAdvertiser` (zero multicast sockets).
    pub fn with_in_memory_advertiser(
        bind_addr: SocketAddr,
        config: HomeKitBridgeConfig,
        store: Arc<dyn PairingStore>,
    ) -> (Self, Arc<InMemoryAdvertiser>) {
        let adv = Arc::new(InMemoryAdvertiser::new());
        let adapter = Self::new(
            bind_addr,
            config,
            store,
            Arc::clone(&adv) as Arc<dyn Advertiser>,
        );
        (adapter, adv)
    }

    /// Replaces the schema-to-HAP `ProjectionRegistry` with a custom or extended one.
    ///
    /// Every protected capability the new registry projects gets the same policy the
    /// built-in ones have (see [`HomeKitBridgeAdapter::protected_request_grants`]).
    pub fn with_projection_registry(mut self, registry: ProjectionRegistry) -> Self {
        for mut grant in Self::protected_request_grants(&self.config.scope, &registry) {
            grant.effect = self.config.critical_request_effect();
            let present = self.manifest.bus_grants.iter().any(|existing| {
                existing.action == grant.action
                    && existing.effect == grant.effect
                    && existing.schema == grant.schema
                    && existing.target == grant.target
            });
            if !present {
                self.manifest.bus_grants.push(grant);
            }
        }
        self.registry = registry;
        self
    }

    /// `Ask` grants that keep Apple Home from moving a protected device by itself.
    ///
    /// The bridge's `Request` grant is a path glob. The core already turns it into an `Ask` for a
    /// protected (`SafetyClass::Critical`) device mounted after the grant, but a device that was
    /// already on the hub when Apple Home was turned on would match the glob's plain `Allow`. One
    /// `Ask` per schema family of every critical projection (state and request schema, since a
    /// device may accept either) outranks the `Any` allow on the same glob, so every lock, garage
    /// door, alarm and valve command asks first by default, whatever the mount order.
    /// The bridge and the hub's device pins apply the owner's explicit opt-in together.
    pub fn protected_request_grants(scope: &PathGlob, registry: &ProjectionRegistry) -> Vec<Grant> {
        let principal =
            PrincipalId::new("/adapters/homekit").expect("static homekit principal valid");
        let mut families = std::collections::BTreeSet::new();
        for rule in registry.rules().iter().filter(|rule| is_critical_rule(rule)) {
            for name in &rule.required_schemas {
                families.insert(name.family().to_string());
            }
            for ch in &rule.characteristics {
                families.insert(ch.state_schema.family().to_string());
                if let Some(request) = &ch.request_schema {
                    families.insert(request.family().to_string());
                }
            }
        }
        families
            .into_iter()
            .map(|family| {
                Grant::new(
                    principal.clone(),
                    BusAction::Request,
                    GrantTarget::PathGlob(scope.clone()),
                    SchemaPattern::Family(family),
                    GrantEffect::Ask,
                    PrincipalId::root(),
                )
            })
            .collect()
    }

    /// Overrides the adapter manifest (for example, to test narrower or restricted bus grants).
    pub fn with_manifest(mut self, manifest: AdapterManifest) -> Self {
        self.manifest = manifest;
        self
    }

    /// Returns a `watch::Receiver` yielding the actual bound `SocketAddr` once listening starts.
    pub fn bound_addr_watcher(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.bound_addr_rx.clone()
    }

    /// Returns the adapter's pairing store handle.
    pub fn pairing_store(&self) -> &Arc<dyn PairingStore> {
        &self.store
    }

    /// Builds the default `AdapterManifest` strictly honoring Wrath's Exfiltration Triangle
    /// and least-privilege defaults:
    /// - `PrincipalKind::Adapter` (bus-stamped `Origin::Adapter`, never `Human`)
    /// - Narrow scope (default `/rooms/**`, never global `/**` unless explicitly configured)
    /// - `SecretMode::DirectLocalOnly` + strictly RFC 1918/loopback `EgressRule::LocalOnly` + `mdns`
    /// - Explicit `BusAction::RegisterSchema` limited strictly to `homekit.identify@1`
    pub fn default_manifest(scope: &PathGlob) -> AdapterManifest {
        let mut manifest = Self::base_manifest(scope);
        manifest.bus_grants.extend(Self::protected_request_grants(
            scope,
            &ProjectionRegistry::with_builtins(),
        ));
        manifest
    }

    fn base_manifest(scope: &PathGlob) -> AdapterManifest {
        let principal =
            PrincipalId::new("/adapters/homekit").expect("static homekit principal valid");
        let owned_prefix = Path::new("/adapters/homekit").expect("static homekit prefix valid");
        let own_glob = PathGlob::new("/adapters/homekit/**").expect("static homekit glob valid");
        let system_bus = Path::new("/system/bus").expect("static bus path valid");
        let identify_schema =
            SchemaName::parse("homekit.identify@1").expect("static identify schema valid");

        AdapterManifest {
            name: "wrath-adapter-homekit".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![SchemaName::adapter_health(), identify_schema.clone()],
            schemas_accepted: Vec::new(),
            bus_grants: vec![
                Grant::new(
                    principal.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(scope.clone()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal.clone(),
                    BusAction::Request,
                    GrantTarget::PathGlob(scope.clone()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                // The names people gave devices, whatever the scope.
                Grant::new(
                    principal.clone(),
                    BusAction::Receive,
                    GrantTarget::ExactPath(
                        Path::new(crate::labels::LAYOUT_PATH).expect("static layout path valid"),
                    ),
                    SchemaPattern::Exact(
                        SchemaName::parse(crate::labels::LAYOUT_SCHEMA)
                            .expect("static layout schema valid"),
                    ),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(own_glob),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal,
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(system_bus),
                    SchemaPattern::Exact(identify_schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![
                SandboxCapability::Egress(EgressRule::LocalOnly {
                    cidrs: vec![
                        "127.0.0.1/32".to_string(),
                        "10.0.0.0/8".to_string(),
                        "172.16.0.0/12".to_string(),
                        "192.168.0.0/16".to_string(),
                    ],
                }),
                SandboxCapability::Hardware("mdns".to_string()),
                SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                    handle: "secret://homekit_pairing_keys".to_string(),
                }),
            ],
        }
    }
}

#[async_trait]
impl Adapter for HomeKitBridgeAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Register the bridge's own identify schema and bridge Thing under /adapters/homekit.
        let identify_schema =
            SchemaName::parse("homekit.identify@1").expect("static identify schema valid");
        let _ = ctx.register_schema(
            Schema::new(
                identify_schema.clone(),
                json!({
                    "type": "object",
                    "required": ["aid"],
                    "properties": {
                        "aid": { "type": "integer" },
                        "target_thing_id": {}
                    }
                }),
            )
            .with_description("Emitted when an Apple Home controller triggers HomeKit Identify"),
        );

        let bridge_path = Path::new("/adapters/homekit/bridge")?;
        let bridge_thing_id = ctx
            .register_thing(
                bridge_path.clone(),
                vec![SchemaName::adapter_health(), identify_schema],
                Vec::new(),
            )
            .ok();

        let listener = match self.prebound_listener.lock().await.take() {
            Some(l) => l,
            None => bind_hap_listener(self.bind_addr)
                .map(|(listener, _)| listener)
                .map_err(|e| CoreError::Adapter(format!("failed to bind {}: {e}", self.bind_addr)))?,
        };
        let local_addr = listener
            .local_addr()
            .map_err(|e| CoreError::Adapter(format!("failed to read local_addr: {e}")))?;
        let _ = self.bound_addr_tx.send(Some(local_addr));

        let mut owner = BridgeOwner::new(
            ctx.clone(),
            self.config.clone(),
            Arc::clone(&self.store),
            Arc::clone(&self.advertiser),
            self.registry.clone(),
            local_addr.port(),
            bridge_thing_id,
        );
        owner.state.report_pairing_lock();

        // What each device is called and who made it. The retained facts already on the hub
        // are taken in before the first accessory list is built, so Apple Home never sees a
        // name that is replaced a moment later.
        let mut label_filters: Vec<RouteFilter> = [
            crate::labels::NAME_SCHEMA,
            crate::labels::CAMERA_INFO_SCHEMA,
            crate::labels::ESPHOME_INFO_SCHEMA,
        ]
        .into_iter()
        .filter_map(|name| SchemaName::parse(name).ok())
        .map(|name| {
            RouteFilter::new(
                GrantTarget::PathGlob(self.config.scope.clone()),
                SchemaPattern::Exact(name),
            )
            .with_retained(true)
        })
        .collect();
        if let (Ok(path), Ok(name)) = (
            Path::new(crate::labels::LAYOUT_PATH),
            SchemaName::parse(crate::labels::LAYOUT_SCHEMA),
        ) {
            label_filters.push(
                RouteFilter::new(GrantTarget::ExactPath(path), SchemaPattern::Exact(name))
                    .with_retained(true),
            );
        }
        let label_subs: Vec<_> = label_filters
            .into_iter()
            .map(|filter| ctx.subscribe_observer(filter, DeliveryClass::Latest { capacity: 64 }))
            .collect();
        for sub in &label_subs {
            while let Some(delivery) = sub.try_recv() {
                owner.apply_label_fact(&delivery.event);
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }

        // Assign AIDs before replaying state, then advertise the populated snapshot.
        owner.refresh_accessories().await;

        // Observe projected state without counting as a handler for Requests.
        let mut schemas = self.registry.state_schemas();
        let availability = wrath_adapter_sdk::schemas::availability();
        if !schemas.contains(&availability) {
            schemas.push(availability);
        }
        let state_subs: Vec<_> = schemas
            .into_iter()
            .map(|schema| {
                let filter = RouteFilter::new(
                    GrantTarget::PathGlob(self.config.scope.clone()),
                    SchemaPattern::Exact(schema),
                )
                .with_retained(true);
                ctx.subscribe_observer(filter, DeliveryClass::Latest { capacity: 128 })
            })
            .collect();
        owner.drain_initial_state(&state_subs);
        owner.publish_advertisement().await;

        // Emit adapter health event on our own Thing.
        if let Some(tid) = bridge_thing_id {
            let _ = ctx.emit(Event::fact(
                tid,
                bridge_path,
                SchemaName::adapter_health(),
                json!({
                    "adapter": self.manifest.name,
                    "status": "running",
                    "port": local_addr.port(),
                }),
                ctx.principal().clone(),
                Origin::Adapter,
            ));
        }

        let mut observers = tokio::task::JoinSet::new();
        for (sub, label) in label_subs
            .into_iter()
            .map(|s| (s, true))
            .chain(state_subs.into_iter().map(|s| (s, false)))
        {
            let state = owner.state.clone();
            observers.spawn(async move {
                while let Some(delivery) = sub.recv().await {
                    let command = if label {
                        Command::Label(delivery.event)
                    } else {
                        Command::Event(delivery.event, None)
                    };
                    if state.submit(command).await.is_err() {
                        break;
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            });
        }

        let listener = serve_hap_listener(listener, owner.state.clone(), shutdown.clone());
        tokio::join!(listener, owner.run(shutdown));
        observers.shutdown().await;
        Ok(())
    }
}
