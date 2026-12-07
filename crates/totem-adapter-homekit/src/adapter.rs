//! `HomeKitBridgeAdapter`: Apple HomeKit HAP-IP Bridge implemented strictly as
//! a Totem `Adapter` consuming ONLY `totem-core`'s public API.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind,
    RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern, SecretMode, SubscriberClass,
};

use crate::mapper::{is_critical_rule, ProjectionRegistry};
use crate::mdns::{Advertiser, InMemoryAdvertiser};
use crate::server::{serve_hap_listener, BridgeState, HomeKitBridgeConfig};
use crate::store::PairingStore;

/// Apple HomeKit HAP-IP Bridge implementing `totem_adapter_sdk::totem_core::Adapter`.
///
/// Holds all cryptographic pairing state and persisted `ThingId -> AID` assignments
/// in its adapter-owned `PairingStore` (zero secrets in `totem-core`) and exposes
/// Totem Things dynamically via `AdapterContext` + `PrincipalSession`.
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

impl HomeKitBridgeAdapter {
    /// Creates a new `HomeKitBridgeAdapter` using the provided pairing store and advertiser.
    pub fn new(
        bind_addr: SocketAddr,
        config: HomeKitBridgeConfig,
        store: Arc<dyn PairingStore>,
        advertiser: Arc<dyn Advertiser>,
    ) -> Self {
        let manifest = Self::default_manifest(&config.scope);
        let (bound_addr_tx, bound_addr_rx) = watch::channel(None);
        Self {
            manifest,
            config,
            bind_addr,
            prebound_listener: Mutex::new(None),
            store,
            advertiser,
            registry: ProjectionRegistry::with_builtins(),
            bound_addr_tx,
            bound_addr_rx,
        }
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
    /// Every protected capability the new registry projects gets the same `Ask` grant the
    /// built-in ones have (see [`HomeKitBridgeAdapter::protected_request_grants`]).
    pub fn with_projection_registry(mut self, registry: ProjectionRegistry) -> Self {
        for grant in Self::protected_request_grants(&self.config.scope, &registry) {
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
    /// door, alarm and valve command from Apple Home asks first, whatever the mount order. A grant
    /// pinned to one device outranks it, so the hub never pins a request `Allow` for the bridge:
    /// for a Genie Aladdin Connect door it pins this same `Ask` instead.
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

    /// Builds the default `AdapterManifest` strictly honoring Totem's Exfiltration Triangle
    /// and least-privilege defaults:
    /// - `PrincipalKind::Adapter` (bus-stamped `Origin::Adapter`, never `Human`)
    /// - Narrow scope (default `/rooms/**`, never global `/**` unless explicitly configured)
    /// - `SecretMode::DirectLocalOnly` + strictly RFC 1918/loopback `EgressRule::LocalOnly` + `mdns`
    /// - Explicit `BusAction::RegisterSchema` limited strictly to `homekit.identify@1`
    pub fn default_manifest(scope: &PathGlob) -> AdapterManifest {
        let principal =
            PrincipalId::new("/adapters/homekit").expect("static homekit principal valid");
        let owned_prefix = Path::new("/adapters/homekit").expect("static homekit prefix valid");
        let own_glob = PathGlob::new("/adapters/homekit/**").expect("static homekit glob valid");
        let system_bus = Path::new("/system/bus").expect("static bus path valid");
        let identify_schema =
            SchemaName::parse("homekit.identify@1").expect("static identify schema valid");

        AdapterManifest {
            name: "totem-adapter-homekit".to_string(),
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
            ]
            .into_iter()
            .chain(Self::protected_request_grants(
                scope,
                &ProjectionRegistry::with_builtins(),
            ))
            .collect(),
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
            None => TcpListener::bind(self.bind_addr)
                .await
                .map_err(|e| CoreError::Adapter(format!("failed to bind {}: {e}", self.bind_addr)))?,
        };
        let local_addr = listener
            .local_addr()
            .map_err(|e| CoreError::Adapter(format!("failed to read local_addr: {e}")))?;
        let _ = self.bound_addr_tx.send(Some(local_addr));

        let state = BridgeState::new(
            ctx.clone(),
            self.config.clone(),
            Arc::clone(&self.store),
            Arc::clone(&self.advertiser),
            self.registry.clone(),
        );
        state.bound_port.store(local_addr.port(), Ordering::Relaxed);
        *state.bridge_thing_id.write() = bridge_thing_id;

        state.report_pairing_lock();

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
                state.apply_label_fact(&delivery.event);
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }

        // Initial Thing discovery + mDNS advertisement publish.
        state.refresh_accessories().await;
        state.publish_advertisement().await;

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

        // Subscribe strictly as a passive observer (`RouteRole::Observer`) to the
        // projected state schemas so the bridge observes every state Fact while
        // never intercepting or counting as a handler for Requests.
        let state_schemas = self.registry.state_schemas();
        let mut event_tasks = Vec::with_capacity(state_schemas.len());
        for state_schema in state_schemas {
            let filter = RouteFilter::new(
                GrantTarget::PathGlob(self.config.scope.clone()),
                SchemaPattern::Exact(state_schema),
            )
            .with_retained(true);
            let sub = ctx.subscribe_observer(filter, DeliveryClass::Latest { capacity: 128 });
            let event_state = Arc::clone(&state);
            let mut event_shutdown = shutdown.clone();
            event_tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        // `watch::Receiver::changed` resolves with `Err` forever once every
                        // sender is dropped, so an `Err` must end the loop exactly like a `true`
                        // shutdown signal: treating it as "not yet" makes this arm ready on
                        // every iteration and the task spins on a core until it is aborted.
                        changed = event_shutdown.changed() => {
                            if changed.is_err() || *event_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe_delivery = sub.recv() => {
                            let Some(delivery) = maybe_delivery else {
                                break;
                            };
                            event_state.handle_bus_event(&delivery.event).await;
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                        }
                    }
                }
            }));
        }

        // A rename, a new name or a maker reported later: rebuild the accessories, which bumps
        // `c#` when what Apple Home shows changed, so it reads the new name without re-pairing.
        for sub in label_subs {
            let label_state = Arc::clone(&state);
            let mut label_shutdown = shutdown.clone();
            event_tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = label_shutdown.changed() => {
                            if changed.is_err() || *label_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe_delivery = sub.recv() => {
                            let Some(delivery) = maybe_delivery else {
                                break;
                            };
                            if label_state.apply_label_fact(&delivery.event) {
                                label_state.refresh_accessories().await;
                            }
                            if let Some(ack) = delivery.ack {
                                ack.ack();
                            }
                        }
                    }
                }
            }));
        }

        // Serve HAP-IP TCP connections until shutdown.
        serve_hap_listener(listener, Arc::clone(&state), shutdown.clone()).await;

        // Clean shutdown: abort event tasks and send the mDNS goodbye through
        // `BridgeState::unpublish_advertisement`, which also clears the publish-suppression
        // record. Calling `Advertiser::unpublish` directly would leave that record populated
        // and silently suppress the next `sf`/`c#` transition after a restart in-process.
        let _ = shutdown.borrow();
        for task in event_tasks {
            task.abort();
        }
        state.unpublish_advertisement().await;
        Ok(())
    }
}
