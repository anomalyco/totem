//! `wrath-adapter-state`: removable durable State Adapter for Wrath.
//!
//! The Adapter owns no hardware and emits nothing (`EgressRule::None`). It persists
//! Thing mounts, Grants, principals and Flows, and restores them into the bus at
//! startup. As a `SubscriberClass::Storage` principal it is always a passive observer:
//! it never counts as a request handler and never receives `ephemeral` schemas.
//!
//! Flow persistence is confirmed-only. The Adapter observes
//! `flow.upsert.request@1` / `flow.remove.request@1` from `/adapters/flow`, remembers
//! the requested change by `correlation_id` in a bounded map, and writes the change
//! only after the matching `flow.*.response@1` from `/adapters/flow` reports `ok: true`.
//!
//! Scenes are kept the same way: a confirmed `scene.capture.response@1` or
//! `scene.rename.response@1` from `/adapters/flow` carries the Scene as the engine stored it,
//! and a confirmed `scene.remove.response@1` names the Scene it removed.

mod principal;
pub mod policy;
mod restore;
mod scene_change;
mod store;

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::watch;
use wrath_adapter_flow::{
    flow_remove_request_schema_name, flow_remove_response_schema_name,
    flow_upsert_request_schema_name, flow_upsert_response_schema_name, FlowRemoveRequest, FlowSpec,
    FlowUpsertRequest, FLOW_REMOVE_REQUEST_SCHEMA, FLOW_REMOVE_RESPONSE_SCHEMA,
    FLOW_UPSERT_REQUEST_SCHEMA, FLOW_UPSERT_RESPONSE_SCHEMA,
};
use scene_change::{confirmed_scene_change, SceneChange, SCENE_RESPONSE_SCHEMAS};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, CorrelationId, Delivery,
    DeliveryClass, EgressRule, EventKind, Grant, GrantEffect, GrantTarget, Path, PathGlob,
    PrincipalId, PrincipalKind, RouteFilter, SandboxCapability, SchemaName, SchemaPattern,
    SubscriberClass,
};

pub use principal::{PrincipalRecord, PrincipalRole, RoleGrants};
pub use restore::{restore_state_into_bus, StartupRestoreReport};
pub use store::{
    MintedPrincipal, PersistedThingMount, StateStorage, StateStore, PRINCIPAL_TOKEN_BYTES,
    PRINCIPAL_TOKEN_PREFIX,
};

/// Path of the Flow Adapter whose confirmed management responses are persisted.
pub const FLOW_ADAPTER_PRINCIPAL: &str = "/adapters/flow";

/// Maximum remembered in-flight Flow management requests (oldest evicted first).
pub const MAX_PENDING_FLOW_REQUESTS: usize = 256;

/// Age after which an unanswered Flow management request is forgotten.
pub const PENDING_FLOW_REQUEST_TTL: Duration = Duration::from_secs(300);

/// Configuration for [`StateAdapter`].
#[derive(Debug, Clone)]
pub struct StateConfig {
    /// Principal identity of the State Adapter.
    pub principal: PrincipalId,
    /// Path subtree owned by this Adapter (never used for hardware here).
    pub owned_prefix: Path,
    /// Durable storage location.
    pub storage: StateStorage,
}

impl Default for StateConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl StateConfig {
    /// Least-privilege default configuration: in-memory storage under `/adapters/state`.
    pub fn new() -> Self {
        Self {
            principal: PrincipalId::new("/adapters/state")
                .expect("static state principal is valid"),
            owned_prefix: Path::new("/adapters/state").expect("static state prefix is valid"),
            storage: StateStorage::InMemory,
        }
    }

    /// Selects the durable storage location.
    pub fn with_storage(mut self, storage: StateStorage) -> Self {
        self.storage = storage;
        self
    }
}

/// Removable durable State Adapter.
pub struct StateAdapter {
    manifest: AdapterManifest,
    store: Arc<StateStore>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl StateAdapter {
    /// Opens the configured store and builds the Adapter manifest.
    pub fn new(config: StateConfig) -> Result<Self, CoreError> {
        let store = Arc::new(StateStore::open(&config.storage)?);
        Self::from_store(config, store)
    }

    /// Builds the Adapter around an already opened store handle.
    pub fn from_store(config: StateConfig, store: Arc<StateStore>) -> Result<Self, CoreError> {
        let manifest = build_manifest(&config)?;
        let (ready_tx, ready_rx) = watch::channel(false);
        Ok(Self {
            manifest,
            store,
            ready_tx,
            ready_rx,
        })
    }

    /// Exposes the underlying [`StateStore`].
    pub fn store(&self) -> &Arc<StateStore> {
        &self.store
    }

    /// Waits until the Adapter has attached its flow-observation route.
    pub async fn wait_ready(&self) -> Result<(), CoreError> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(CoreError::Adapter(
                    "state adapter shut down before becoming ready".to_string(),
                ));
            }
        }
    }
}

fn build_manifest(config: &StateConfig) -> Result<AdapterManifest, CoreError> {
    let flow_glob = PathGlob::new(format!("{FLOW_ADAPTER_PRINCIPAL}/**"))?;
    let schemas = flow_schema_names();
    let bus_grants = schemas
        .iter()
        .map(|schema| {
            Grant::new(
                config.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(flow_glob.clone()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true)
        })
        .collect();

    let manifest = AdapterManifest {
        name: "wrath-adapter-state".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        principal: config.principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Storage,
        owned_prefix: config.owned_prefix.clone(),
        is_policy_adapter: false,
        schemas_emitted: Vec::new(),
        schemas_accepted: schemas,
        bus_grants,
        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
    };
    manifest.validate()?;
    Ok(manifest)
}

fn flow_schema_names() -> Vec<SchemaName> {
    vec![
        flow_upsert_request_schema_name(),
        flow_upsert_response_schema_name(),
        flow_remove_request_schema_name(),
        flow_remove_response_schema_name(),
    ]
    .into_iter()
    .chain(
        SCENE_RESPONSE_SCHEMAS
            .iter()
            .map(|name| SchemaName::parse(name).expect("static scene schema is valid")),
    )
    .collect()
}

enum PendingFlowOp {
    Upsert(Box<FlowSpec>),
    Remove(String),
}

struct PendingEntry {
    op: PendingFlowOp,
    inserted: Instant,
}

#[derive(Default)]
struct PendingFlows {
    entries: HashMap<CorrelationId, PendingEntry>,
    order: VecDeque<CorrelationId>,
}

impl PendingFlows {
    fn remember(&mut self, correlation: CorrelationId, op: PendingFlowOp) {
        self.prune();
        // Refuse to overwrite an already-tracked correlation_id so a spoofed event
        // can never replace the pending FlowSpec before the Flow Adapter confirms it.
        if self.entries.contains_key(&correlation) {
            return;
        }
        while self.entries.len() >= MAX_PENDING_FLOW_REQUESTS {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(correlation);
        self.entries.insert(
            correlation,
            PendingEntry {
                op,
                inserted: Instant::now(),
            },
        );
    }

    fn take(&mut self, correlation: CorrelationId) -> Option<PendingFlowOp> {
        self.prune();
        let removed = self.entries.remove(&correlation).map(|entry| entry.op);
        if removed.is_some() {
            self.order.retain(|id| *id != correlation);
        }
        removed
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, entry| now.duration_since(entry.inserted) < PENDING_FLOW_REQUEST_TTL);
        let entries = &self.entries;
        self.order.retain(|id| entries.contains_key(id));
    }
}

#[async_trait]
impl Adapter for StateAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let filter = RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new(format!("{FLOW_ADAPTER_PRINCIPAL}/**"))?),
            SchemaPattern::Any,
        )
        .with_retained(false);
        let flow_sub = ctx.subscribe_observer(filter, DeliveryClass::Reliable { capacity: 256 });

        let mut pending = PendingFlows::default();
        let _ = self.ready_tx.send(true);

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe = flow_sub.recv() => {
                    let Some(delivery) = maybe else { break };
                    self.handle_delivery(delivery, &mut pending).await;
                }
            }
        }
        Ok(())
    }
}

impl StateAdapter {
    async fn handle_delivery(&self, delivery: Delivery, pending: &mut PendingFlows) {
        let Delivery { event, ack } = delivery;
        self.process_flow_event(event, pending).await;
        // Always acknowledge Reliable deliveries so RouteQueue.unacked stays bounded.
        if let Some(handle) = ack {
            handle.ack();
        }
    }

    async fn process_flow_event(&self, event: wrath_adapter_sdk::wrath_core::Event, pending: &mut PendingFlows) {
        if event.path.as_str() != FLOW_ADAPTER_PRINCIPAL {
            return;
        }
        let schema = event.schema.as_str();

        if SCENE_RESPONSE_SCHEMAS.contains(&schema) {
            if matches!(event.kind, EventKind::Response { .. })
                && event.emitter.as_str() == FLOW_ADAPTER_PRINCIPAL
            {
                self.persist_scene_change(confirmed_scene_change(schema, &event.payload))
                    .await;
            }
            return;
        }

        if schema == FLOW_UPSERT_REQUEST_SCHEMA {
            let EventKind::Request { correlation_id, .. } = event.kind else {
                return;
            };
            match serde_json::from_value::<FlowUpsertRequest>(event.payload.clone()) {
                Ok(request) => {
                    pending.remember(correlation_id, PendingFlowOp::Upsert(Box::new(request.spec)));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "ignored malformed flow.upsert.request@1");
                }
            }
            return;
        }

        if schema == FLOW_REMOVE_REQUEST_SCHEMA {
            let EventKind::Request { correlation_id, .. } = event.kind else {
                return;
            };
            match serde_json::from_value::<FlowRemoveRequest>(event.payload.clone()) {
                Ok(request) => {
                    pending.remember(correlation_id, PendingFlowOp::Remove(request.id));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "ignored malformed flow.remove.request@1");
                }
            }
            return;
        }

        if schema != FLOW_UPSERT_RESPONSE_SCHEMA && schema != FLOW_REMOVE_RESPONSE_SCHEMA {
            return;
        }
        let EventKind::Response { correlation_id } = event.kind else {
            return;
        };
        if event.emitter.as_str() != FLOW_ADAPTER_PRINCIPAL {
            return;
        }
        if event.payload.get("ok").and_then(|value| value.as_bool()) != Some(true) {
            let _ = pending.take(correlation_id);
            return;
        }

        match pending.take(correlation_id) {
            Some(PendingFlowOp::Upsert(spec)) => {
                let flow_id = spec.id.clone();
                let store = Arc::clone(&self.store);
                let outcome = tokio::task::spawn_blocking(move || store.upsert_flow(&spec)).await;
                log_persist(outcome, "Flow", &flow_id, true);
            }
            Some(PendingFlowOp::Remove(flow_id)) => {
                let store = Arc::clone(&self.store);
                let id = flow_id.clone();
                let outcome =
                    tokio::task::spawn_blocking(move || store.remove_flow(&id).map(|_removed| ()))
                        .await;
                log_persist(outcome, "Flow", &flow_id, false);
            }
            None => {}
        }
    }
}

impl StateAdapter {
    async fn persist_scene_change(&self, change: Option<SceneChange>) {
        let Some(change) = change else { return };
        let store = Arc::clone(&self.store);
        match change {
            SceneChange::Keep(scene) => {
                let id = scene.id.clone();
                let outcome = tokio::task::spawn_blocking(move || store.upsert_scene(&scene)).await;
                log_persist(outcome, "Scene", &id, true);
            }
            SceneChange::Forget(id) => {
                let scene_id = id.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    store.remove_scene(&scene_id).map(|_removed| ())
                })
                .await;
                log_persist(outcome, "Scene", &id, false);
            }
        }
    }
}

fn log_persist(
    outcome: Result<Result<(), CoreError>, tokio::task::JoinError>,
    kind: &str,
    id: &str,
    upsert: bool,
) {
    match outcome {
        Ok(Ok(())) => {
            if upsert {
                tracing::debug!(flow_id = id, kind = kind, "persisted confirmed change");
            } else {
                tracing::debug!(flow_id = id, kind = kind, "applied confirmed removal");
            }
        }
        Ok(Err(err)) => {
            tracing::warn!(error = %err, flow_id = id, kind = kind, "failed to persist confirmed change");
        }
        Err(err) => {
            tracing::warn!(error = %err, flow_id = id, kind = kind, "state persistence task failed");
        }
    }
}
