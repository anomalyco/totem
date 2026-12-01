//! Adapter primitive, public AdapterContext, Supervisor, capability-checked
//! PrincipalSession for gateway adapters, and clean-room functional Flow helper.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::bus::{EventBus, Subscription};
use crate::error::{CoreError, ManifestError};
use crate::event::{
    BusId, Event, EventId, GrantApprovalPayload, GrantAskPayload, Origin, Provenance,
};
use crate::grant::{
    validate_sandbox_capabilities, BusAction, Grant, GrantCheck, GrantDecision, GrantEffect,
    GrantEpoch, GrantTarget, PrincipalId, SandboxCapability, StreamCapabilityToken,
};
use crate::path::{Path, ReplacementResult, ThingId, ThingRecord};
use crate::route::{DeliveryClass, Route, RouteFilter};
use crate::schema::{SafetyClass, Schema, SchemaName, SchemaPattern, SubscriberClass};

/// Lifecycle status of a supervised adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AdapterStatus {
    Starting,
    Running,
    Stopped,
    Failed { message: String },
}

/// Public health summary for an adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AdapterHealth {
    pub adapter: String,
    pub principal: PrincipalId,
    pub status: AdapterStatus,
}

/// Declarative manifest every adapter ships before starting.
///
/// Validated against the Exfiltration Triangle invariant before any adapter may run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AdapterManifest {
    pub name: String,
    pub version: String,
    pub principal: PrincipalId,
    #[serde(default)]
    pub subscriber_class: SubscriberClass,
    pub owned_prefix: Path,
    #[serde(default)]
    pub is_policy_adapter: bool,
    #[serde(default)]
    pub schemas_emitted: Vec<SchemaName>,
    #[serde(default)]
    pub schemas_accepted: Vec<SchemaName>,
    #[serde(default)]
    pub bus_grants: Vec<Grant>,
    #[serde(default)]
    pub sandbox: Vec<SandboxCapability>,
}

impl AdapterManifest {
    /// Validates manifest metadata and off-bus sandbox capabilities (Exfiltration Triangle).
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.name.trim().is_empty() {
            return Err(ManifestError::EmptyName);
        }
        if self.version.trim().is_empty() {
            return Err(ManifestError::EmptyVersion);
        }
        validate_sandbox_capabilities(&self.sandbox)?;
        Ok(())
    }
}

/// Public Adapter trait implemented identically by built-in and third-party adapters.
#[async_trait]
pub trait Adapter: Send + Sync + 'static {
    fn manifest(&self) -> &AdapterManifest;

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError>;
}

/// Handle returned when the `Supervisor` starts an adapter.
#[derive(Debug, Clone)]
pub struct AdapterHandle {
    pub principal: PrincipalId,
    pub effective_sandbox: Vec<SandboxCapability>,
}

/// Capability-checked public context handed to every adapter.
///
/// Built-in adapters (including the HTTP/SSE server) compile strictly against this API.
#[derive(Clone)]
pub struct AdapterContext {
    manifest: AdapterManifest,
    bus: Arc<EventBus>,
    supervisor: Weak<Supervisor>,
}

impl AdapterContext {
    pub fn bus_id(&self) -> &BusId {
        self.bus.bus_id()
    }

    pub fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    pub fn principal(&self) -> &PrincipalId {
        &self.manifest.principal
    }

    /// Number of adapters currently running under the supervisor.
    pub fn running_adapter_count(&self) -> usize {
        self.supervisor
            .upgrade()
            .map(|sup| sup.running_count())
            .unwrap_or(0)
    }

    /// Registers a new Thing under this adapter's `owned_prefix`.
    pub fn register_thing(
        &self,
        path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> Result<ThingId, CoreError> {
        if !path.is_under(&self.manifest.owned_prefix) {
            return Err(CoreError::Denied(format!(
                "path '{path}' is outside adapter owned_prefix '{}'",
                self.manifest.owned_prefix
            )));
        }
        self.bus
            .paths()
            .register(path, schemas_emitted, schemas_accepted)
    }

    /// Mounts an alias path for `thing_id`, enforcing `BusAction::Mount` on BOTH source and destination.
    pub fn mount_alias(&self, thing_id: ThingId, destination: Path) -> Result<(), CoreError> {
        self.bus
            .mount_alias_as(&self.manifest.principal, thing_id, destination)
    }

    /// Moves a mounted path from `from` to `to`, keeping the exact same `ThingId`
    /// and enforcing `BusAction::Mount` on BOTH `from` and `to`.
    pub fn rename_path(&self, from: &Path, to: Path) -> Result<ThingId, CoreError> {
        self.bus
            .rename_path_as(&self.manifest.principal, from, to)
    }

    /// Explicitly replaces the backing hardware at `path`, minting a brand-new `ThingId`
    /// so old grants pinned to the previous identity never transfer.
    pub fn replace_hardware(&self, path: &Path) -> Result<ReplacementResult, CoreError> {
        if !path.is_under(&self.manifest.owned_prefix) {
            return Err(CoreError::Denied(format!(
                "path '{path}' is outside adapter owned_prefix '{}'",
                self.manifest.owned_prefix
            )));
        }
        self.bus.paths().replace_hardware(path)
    }

    /// Registers a versioned schema descriptor in the core registry.
    pub fn register_schema(&self, schema: Schema) -> Result<(), CoreError> {
        self.bus.schemas().register(schema)
    }

    /// Emits an event stamped with this adapter's principal identity.
    pub fn emit(&self, mut event: Event) -> Result<EventId, CoreError> {
        event.emitter = self.manifest.principal.clone();
        self.bus.emit(event)
    }

    /// Submits a correlated request event stamped with this adapter's principal identity.
    pub async fn request(&self, mut event: Event) -> Result<Event, CoreError> {
        event.emitter = self.manifest.principal.clone();
        self.bus.request(event).await
    }

    /// Subscribes to events matching `filter` using this adapter's principal and `SubscriberClass`.
    pub fn subscribe(&self, filter: RouteFilter, delivery: DeliveryClass) -> Subscription {
        let route = Route::new(
            self.manifest.principal.clone(),
            self.manifest.subscriber_class,
            filter,
            delivery,
        );
        self.bus.subscribe(route)
    }

    /// Spawns a child adapter whose effective grants are strictly the monotonic
    /// intersection `effective(parent) ∩ child_manifest`.
    pub fn spawn_child(&self, child: Arc<dyn Adapter>) -> Result<AdapterHandle, CoreError> {
        let sup = self
            .supervisor
            .upgrade()
            .ok_or_else(|| CoreError::Adapter("supervisor is no longer available".to_string()))?;
        sup.spawn_child_adapter(&self.manifest.principal, child)
    }

    /// Mints a short-lived `StreamCapabilityToken` for this adapter's principal.
    pub fn mint_stream_token(
        &self,
        target: GrantTarget,
        schema: SchemaPattern,
        ttl_secs: u64,
    ) -> Result<StreamCapabilityToken, CoreError> {
        self.bus
            .grants()
            .mint_stream_token(&self.manifest.principal, target, schema, ttl_secs)
    }

    /// Verifies a `StreamCapabilityToken`'s HMAC signature, TTL, and live `GrantEpoch`.
    pub fn verify_stream_token(&self, token: &StreamCapabilityToken) -> Result<(), CoreError> {
        self.bus.grants().verify_stream_token(token)
    }

    /// Opens a capability-checked `PrincipalSession` for an authenticated client presenting
    /// a valid `StreamCapabilityToken`.
    ///
    /// Gateway adapters (HTTP/SSE, MCP, CLI) use this public method so every remote client
    /// is enforced as a first-class principal without private core hooks.
    pub fn open_session(
        &self,
        token: &StreamCapabilityToken,
    ) -> Result<PrincipalSession, CoreError> {
        self.bus.grants().verify_stream_token(token)?;
        Ok(PrincipalSession {
            token: token.clone(),
            bus: Arc::clone(&self.bus),
        })
    }
}

/// Authenticated, epoch-bound session for a remote or client principal.
///
/// Every action re-verifies the token's live `GrantEpoch`, so revoking a grant immediately
/// rejects subsequent calls and notifies active streams via [`Self::watch_epoch`].
#[derive(Clone)]
pub struct PrincipalSession {
    token: StreamCapabilityToken,
    bus: Arc<EventBus>,
}

impl PrincipalSession {
    pub fn principal(&self) -> &PrincipalId {
        &self.token.principal
    }

    pub fn grant_epoch(&self) -> GrantEpoch {
        self.token.grant_epoch
    }

    /// Verifies the session token is still valid and its `GrantEpoch` has not been revoked.
    pub fn verify_active(&self) -> Result<(), CoreError> {
        self.bus.grants().verify_stream_token(&self.token)
    }

    /// Watches `GrantEpoch` changes for this session's principal so active SSE/stream
    /// connections terminate the instant a grant is revoked.
    pub fn watch_epoch(&self) -> watch::Receiver<GrantEpoch> {
        self.bus.grants().watch_epoch(&self.token.principal)
    }

    /// Resolves a path to its currently mounted `ThingId`.
    pub fn resolve_path(&self, path: &Path) -> Option<ThingId> {
        self.bus.paths().resolve(path)
    }

    /// Emits an event as this session's authenticated principal.
    pub fn emit(&self, mut event: Event) -> Result<EventId, CoreError> {
        self.verify_active()?;
        event.emitter = self.token.principal.clone();
        self.bus.emit(event)
    }

    /// Submits a correlated request event as this session's authenticated principal.
    pub async fn request(&self, mut event: Event) -> Result<Event, CoreError> {
        self.verify_active()?;
        event.emitter = self.token.principal.clone();
        self.bus.request(event).await
    }

    /// Subscribes to matching events as this session's authenticated principal.
    pub fn subscribe(
        &self,
        filter: RouteFilter,
        delivery: DeliveryClass,
        subscriber_class: SubscriberClass,
    ) -> Result<Subscription, CoreError> {
        self.verify_active()?;
        let route = Route::new(self.token.principal.clone(), subscriber_class, filter, delivery);
        Ok(self.bus.subscribe(route))
    }

    /// Lists registered Thing paths visible to this principal's active `Receive` grants.
    pub fn list_paths(&self) -> Result<Vec<ThingRecord>, CoreError> {
        self.verify_active()?;
        let now = Utc::now();
        let grants = self.bus.grants();
        let schemas = self.bus.schemas();
        let all = self.bus.paths().list();
        let fallback_schema = SchemaName::parse("state@1").expect("static schema valid");

        let mut visible = Vec::new();
        for rec in all {
            let candidate_schemas: Vec<&SchemaName> = if rec.schemas_emitted.is_empty() {
                vec![&fallback_schema]
            } else {
                rec.schemas_emitted.iter().collect()
            };

            let mut all_paths = Vec::with_capacity(1 + rec.aliases.len());
            all_paths.push(&rec.primary_path);
            all_paths.extend(rec.aliases.iter());

            let allowed = all_paths.iter().any(|p| {
                candidate_schemas.iter().any(|s| {
                    let check = GrantCheck {
                        principal: &self.token.principal,
                        subscriber_class: SubscriberClass::Standard,
                        action: BusAction::Receive,
                        thing_id: rec.thing_id,
                        path: p,
                        schema: s,
                        schema_ephemeral: schemas.is_ephemeral(s),
                        schema_safety: schemas.safety_class(s),
                        thing_mounted_at: rec.mount_timestamps.get(p.as_str()).copied(),
                        provenance: Provenance::from_origin(Origin::Human),
                        hop_count: 1,
                        now,
                    };
                    matches!(grants.evaluate(&check), GrantDecision::Allow { .. })
                })
            });

            if allowed {
                visible.push(rec);
            }
        }
        Ok(visible)
    }

    /// Lists schemas matched by this principal's active non-Deny grants.
    pub fn list_schemas(&self) -> Result<Vec<Schema>, CoreError> {
        self.verify_active()?;
        let my_grants = self.bus.grants().list_for_principal(&self.token.principal);
        let all_schemas = self.bus.schemas().list();
        let filtered = all_schemas
            .into_iter()
            .filter(|schema| {
                my_grants
                    .iter()
                    .any(|g| g.effect != GrantEffect::Deny && g.schema.matches(&schema.name))
            })
            .collect();
        Ok(filtered)
    }

    /// Lists this principal's own active grants.
    pub fn list_grants(&self) -> Result<Vec<Grant>, CoreError> {
        self.verify_active()?;
        Ok(self.bus.grants().list_for_principal(&self.token.principal))
    }

    /// Looks up a pending `Ask` payload by `approval_id`.
    pub fn pending_ask(&self, approval_id: Uuid) -> Result<Option<GrantAskPayload>, CoreError> {
        self.verify_active()?;
        Ok(self.bus.pending_ask(approval_id))
    }

    /// Submits a human approval or denial bound to `(approval_id, correlation_id, payload_hash, expires_at)`.
    pub fn submit_approval(
        &self,
        approval: GrantApprovalPayload,
    ) -> Result<EventId, CoreError> {
        self.verify_active()?;
        let schema = if approval.approved {
            SchemaName::grant_approved()
        } else {
            SchemaName::grant_denied()
        };
        let payload = serde_json::to_value(&approval)
            .map_err(|e| CoreError::Adapter(format!("failed to serialize approval: {e}")))?;
        let event = Event::fact(
            self.bus.system_thing_id(),
            Path::new("/system/bus").expect("static bus path valid"),
            schema,
            payload,
            self.token.principal.clone(),
            Origin::Human,
        );
        self.bus.emit(event)
    }
}

struct SupervisedEntry {
    manifest: AdapterManifest,
    effective_sandbox: Vec<SandboxCapability>,
    status: AdapterStatus,
    shutdown_tx: watch::Sender<bool>,
}

/// Core supervisor starting, monitoring, and stopping adapters.
pub struct Supervisor {
    bus: Arc<EventBus>,
    entries: RwLock<HashMap<PrincipalId, SupervisedEntry>>,
}

impl Supervisor {
    /// Creates a new `Supervisor` bound to `bus`.
    pub fn new(bus: Arc<EventBus>) -> Arc<Self> {
        Arc::new(Self {
            bus,
            entries: RwLock::new(HashMap::new()),
        })
    }

    pub fn bus(&self) -> &Arc<EventBus> {
        &self.bus
    }

    /// Starts a top-level adapter approved by `PrincipalId::root()`.
    pub fn start_root_adapter(
        self: &Arc<Self>,
        adapter: Arc<dyn Adapter>,
    ) -> Result<AdapterHandle, CoreError> {
        let manifest = adapter.manifest().clone();
        manifest.validate()?;

        if manifest.is_policy_adapter {
            self.bus
                .grants()
                .register_policy_principal(manifest.principal.clone());
        }

        for mut grant in manifest.bus_grants.clone() {
            grant.principal = manifest.principal.clone();
            grant.issued_by = PrincipalId::root();
            self.bus.grants().add_grant(grant)?;
        }

        let effective_sandbox = manifest.sandbox.clone();
        self.launch_adapter(adapter, manifest, effective_sandbox)
    }

    /// Spawns a child adapter on behalf of `parent_principal`.
    ///
    /// Checks `BusAction::Spawn` on `parent_principal`, validates the child manifest
    /// (including Exfiltration Triangle), and installs only the monotonic intersection
    /// `effective(parent) ∩ child_manifest`.
    pub fn spawn_child_adapter(
        self: &Arc<Self>,
        parent_principal: &PrincipalId,
        child: Arc<dyn Adapter>,
    ) -> Result<AdapterHandle, CoreError> {
        let child_manifest = child.manifest().clone();
        child_manifest.validate()?;

        if child_manifest.is_policy_adapter {
            return Err(CoreError::PolicySelfElevation(
                "child adapters cannot self-register as a policy adapter".to_string(),
            ));
        }

        // Verify parent holds BusAction::Spawn for child's owned_prefix.
        let spawn_schema = SchemaName::adapter_health();
        let spawn_thing = self
            .bus
            .paths()
            .resolve(&child_manifest.owned_prefix)
            .unwrap_or_else(|| self.bus.system_thing_id());
        let spawn_check = GrantCheck {
            principal: parent_principal,
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Spawn,
            thing_id: spawn_thing,
            path: &child_manifest.owned_prefix,
            schema: &spawn_schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: None,
            provenance: Provenance::from_origin(Origin::Adapter),
            hop_count: 1,
            now: Utc::now(),
        };
        if !matches!(
            self.bus.grants().evaluate(&spawn_check),
            GrantDecision::Allow { .. }
        ) {
            return Err(CoreError::Denied(format!(
                "parent '{parent_principal}' lacks Spawn grant for '{}'",
                child_manifest.owned_prefix
            )));
        }

        let parent_sandbox = self
            .entries
            .read()
            .get(parent_principal)
            .map(|e| e.effective_sandbox.clone())
            .unwrap_or_default();

        let effective = self.bus.grants().delegate_for_child(
            parent_principal,
            &child_manifest.principal,
            &child_manifest.bus_grants,
            &child_manifest.sandbox,
            &parent_sandbox,
            self.bus.paths(),
        )?;

        for grant in effective.bus_grants {
            self.bus.grants().add_grant(grant)?;
        }

        self.launch_adapter(child, child_manifest, effective.sandbox)
    }

    fn launch_adapter(
        self: &Arc<Self>,
        adapter: Arc<dyn Adapter>,
        manifest: AdapterManifest,
        effective_sandbox: Vec<SandboxCapability>,
    ) -> Result<AdapterHandle, CoreError> {
        let principal = manifest.principal.clone();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        {
            let mut guard = self.entries.write();
            if guard.contains_key(&principal) {
                return Err(CoreError::Adapter(format!(
                    "adapter '{principal}' is already registered"
                )));
            }
            guard.insert(
                principal.clone(),
                SupervisedEntry {
                    manifest: manifest.clone(),
                    effective_sandbox: effective_sandbox.clone(),
                    status: AdapterStatus::Running,
                    shutdown_tx,
                },
            );
        }

        let ctx = AdapterContext {
            manifest: manifest.clone(),
            bus: Arc::clone(&self.bus),
            supervisor: Arc::downgrade(self),
        };
        let sup_weak = Arc::downgrade(self);
        let task_principal = principal.clone();
        let is_policy = manifest.is_policy_adapter;

        tokio::spawn(async move {
            let result = adapter.run(ctx, shutdown_rx).await;
            if let Some(sup) = sup_weak.upgrade() {
                let mut guard = sup.entries.write();
                if let Some(entry) = guard.get_mut(&task_principal) {
                    entry.status = match result {
                        Ok(()) => AdapterStatus::Stopped,
                        Err(err) => AdapterStatus::Failed {
                            message: err.to_string(),
                        },
                    };
                }
                if is_policy {
                    let any_policy_running = guard.values().any(|e| {
                        e.manifest.is_policy_adapter && matches!(e.status, AdapterStatus::Running)
                    });
                    if !any_policy_running {
                        sup.bus.grants().set_policy_active(false);
                    }
                }
            }
        });

        Ok(AdapterHandle {
            principal,
            effective_sandbox,
        })
    }

    /// Signals a running adapter to stop and marks it stopped.
    ///
    /// If the removed adapter was the last active policy adapter, the core
    /// immediately transitions to fail-closed mode on `Ask` and unknowns.
    pub fn stop_adapter(&self, principal: &PrincipalId) -> bool {
        let mut guard = self.entries.write();
        let Some(entry) = guard.remove(principal) else {
            return false;
        };
        let _ = entry.shutdown_tx.send(true);
        if entry.manifest.is_policy_adapter {
            let any_policy_running = guard
                .values()
                .any(|e| e.manifest.is_policy_adapter && matches!(e.status, AdapterStatus::Running));
            if !any_policy_running {
                self.bus.grants().set_policy_active(false);
            }
        }
        true
    }

    /// Stops all supervised adapters.
    pub fn shutdown_all(&self) {
        let mut guard = self.entries.write();
        for (_, entry) in guard.drain() {
            let _ = entry.shutdown_tx.send(true);
        }
    }

    /// Returns the lifecycle status of an adapter.
    pub fn status(&self, principal: &PrincipalId) -> Option<AdapterStatus> {
        self.entries.read().get(principal).map(|e| e.status.clone())
    }

    /// Returns the effective sandbox capabilities granted to a running adapter.
    pub fn effective_sandbox(&self, principal: &PrincipalId) -> Option<Vec<SandboxCapability>> {
        self.entries
            .read()
            .get(principal)
            .map(|e| e.effective_sandbox.clone())
    }

    /// Returns the count of currently running adapters.
    pub fn running_count(&self) -> usize {
        self.entries
            .read()
            .values()
            .filter(|e| matches!(e.status, AdapterStatus::Running))
            .count()
    }
}

/// Pure reducer function mapping an incoming `Event` to zero or more output `Event`s.
pub type FlowReducer = Arc<dyn Fn(&Event) -> Vec<Event> + Send + Sync>;

/// Clean-room functional Flow helper: a pure reducer `Fn(&Event) -> Vec<Event>` running
/// as a standard `Adapter` over `Route`s.
pub struct Flow {
    manifest: AdapterManifest,
    filter: RouteFilter,
    delivery: DeliveryClass,
    reducer: FlowReducer,
}

impl Flow {
    pub fn new<F>(
        manifest: AdapterManifest,
        filter: RouteFilter,
        delivery: DeliveryClass,
        reducer: F,
    ) -> Self
    where
        F: Fn(&Event) -> Vec<Event> + Send + Sync + 'static,
    {
        Self {
            manifest,
            filter,
            delivery,
            reducer: Arc::new(reducer),
        }
    }
}

#[async_trait]
impl Adapter for Flow {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let sub = ctx.subscribe(self.filter.clone(), self.delivery);
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let incoming = delivery.event;
                    let outputs = (self.reducer)(&incoming);
                    for mut out in outputs {
                        if out.causality.caused_by.is_none() {
                            out.causality.trace_id = incoming.causality.trace_id;
                            out.causality.caused_by = Some(incoming.id);
                            out.causality.hop_count = incoming.causality.hop_count;
                        }
                        out.provenance = out.provenance.merge_parent(&incoming.provenance);
                        let _ = ctx.emit(out);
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
