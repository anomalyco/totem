//! The Wrath configuration Adapter: a removable, agent-writable configuration Thing.
//!
//! The Adapter owns one [`ConfigStore`] on disk and exposes it over the bus as a single
//! Thing mounted at its owned prefix (by default `/adapters/config`). Humans, the CLI,
//! MCP clients and AI agents all write configuration the same way: by emitting a versioned
//! Request on the bus, under `wrath-core` Grants. Nothing writes the configuration tree
//! directly.
//!
//! # One Adapter per configuration root
//!
//! [`ConfigStore::open`] takes an **exclusive** advisory lock on `<root>/.lock` and holds
//! it for the life of the store, so exactly one store — and therefore one Adapter — can
//! hold a given root at a time. A second store or Adapter on the same root fails fast
//! instead of racing. `home.toml`, `rooms.toml` and `flows/*.toml` are machine-owned
//! documents: a rewrite drops hand-written comments, and an unknown key is a validation
//! error, not a silently ignored typo.
//!
//! # Request handling
//!
//! Every delivered Request is answered; a Request is never dropped without a Response —
//! with two documented exceptions:
//!
//! * a Request that arrives with its causal hop budget already exhausted
//!   (`causality.hop_count == 0`) is refused **before any work is done**: no store call,
//!   no Response, no Fact. A Response and a Fact derived from such a Request would both be
//!   rejected by the bus with `LoopDetected`, so answering is impossible; doing the work
//!   first would leave a real mutation on disk that nothing can audit and that the caller
//!   sees as a timeout. The same applies to reads: with no hop budget left the Adapter
//!   cannot answer, so it must not do the work.
//! * a Request for a schema this Adapter does not own is never delivered here in the first
//!   place: the Adapter holds no `Receive` grant for it, so `wrath-core` rejects it with
//!   its own `NoRoute` rejection. That is a rejection, not a silent timeout.
//!
//! For each Request that arrives with budget left, in this order:
//!
//! 1. a payload whose JSON serialisation is larger than [`MAX_CONFIG_FILE_BYTES`] is
//!    refused, so one Request cannot make the Adapter do unbounded work;
//! 2. the raw payload is scanned for plaintext secrets ([`scan_json_for_secrets`]) on the
//!    blocking pool, and a payload that fails is refused with a redaction-safe message.
//!    This is a **paste guard, not a proof**: it rejects raw tokens and tokens wrapped in a
//!    `${ENV_VAR}` / `secret://` reference, but a Request carrying a secret has already
//!    been fanned out by the bus before the Adapter ever sees it, so callers must never
//!    put secrets in a payload in the first place;
//! 3. the payload is parsed, and a malformed payload (including an unknown field, because
//!    request payloads deny unknown fields) is refused;
//! 4. for mutations only, a Request whose provenance is `tainted_by_external` is refused.
//!    **Every** `Receive` grant in the manifest additionally declares `deny_tainted_llm`,
//!    so `wrath-core` refuses delivery of any `llm_derived && tainted_by_external` Request —
//!    reads included — before the Adapter sees it at all; the Adapter's own refusal is what
//!    covers every other `tainted_by_external` mutation caller, including a non-LLM
//!    `ExternalUntrusted` principal. An un-tainted AI agent (`llm_derived` alone) may
//!    mutate, and the audit Fact records that it did;
//! 5. a `reason` longer than [`MAX_REASON_LEN`] characters is refused;
//! 6. `dry_run: true` validates the change and writes nothing;
//! 7. a real mutation runs through the store inside `tokio::task::spawn_blocking`, because
//!    the store does atomic `fsync` writes and must not block the runtime.
//!
//! # The audit Fact
//!
//! Every mutation emits a causal `config.changed@1` Fact derived from the causing Request,
//! so the Timeline shows who changed configuration, from where, and why. A mutation whose
//! target tree is already identical to the live tree publishes no revision, and still emits
//! exactly one Fact with an empty `changed_paths` and the unchanged revision, so the
//! Timeline records that a request produced no change. A `dry_run` and a failed mutation
//! emit nothing.
//!
//! The Fact must not be lost:
//!
//! * if the derived emit fails, the Adapter retries **once** as a **root** Fact (no causal
//!   link; the payload still carries `request_id` and `correlation_id`);
//! * if that retry fails too, the revision stays unannounced on disk, and the next startup
//!   announces the head revision with a single root [`CHANGE_RECONCILE`] Fact;
//! * after any successful emit the revision is recorded as announced on disk, so a crash
//!   between the write and the announce is detectable.
//!
//! Only the **head** revision is re-announced at startup, and it is re-announced as a
//! non-causal root Fact: an intermediate revision whose Fact was lost is **not**
//! re-announced.
//!
//! # Taint
//!
//! `wrath-core` carries taint only through `caused_by` (decision 0007): serving a tainted read
//! marks that read's Response, and nothing else this Adapter emits afterwards. The manifest
//! still declares `deny_tainted_llm` on **every** `Receive` grant it holds, reads included, so
//! `wrath-core` refuses to deliver an `llm_derived && tainted_by_external` Request to this
//! Adapter at all.
//!
//! # Grants and the Critical mutation schemas
//!
//! The five mutation request schemas are declared [`wrath_adapter_sdk::wrath_core::SafetyClass::Critical`].
//! `Critical` is not a blanket "the core always asks": `wrath-core` compares the Thing's
//! `mounted_at` with the grant's `created_at`, and downgrades to `Ask` only a grant that
//! **predates** the mount and is not pinned to a `ThingId`. A path-glob grant issued
//! **after** the mount auto-allows the mutation, and an unknown mount time counts as newly
//! mounted.
//!
//! On a **fresh start** the manifest's own mutation `Receive` grants are stamped at
//! construction, so they predate the Thing's mount: they are downgraded to `Ask`, and a
//! `Critical` mutation is undeliverable until an operator or a policy adapter adds a
//! `ThingId`-pinned `Receive` grant (and the caller a pinned `Request` grant). Pinning is
//! a **prerequisite** for serving mutations at all, not hardening. When no policy adapter
//! is active the downgrade becomes `Deny(PolicyUnavailable)` instead of `Ask`, so an
//! unpinned Critical mutation is refused outright rather than waiting for approval.
//!
//! `wrath-core` has no persistence for `ThingId` pins: they live in the running core's
//! grant table only, so they are per-process and must be re-issued on every start. A
//! restart of this Adapter therefore re-opens the mutation schemas to any path-glob
//! `Allow` created while the Thing was mounted, unless the pins are re-issued.
//!
//! # Direct store access
//!
//! [`ConfigStore`] stays public for a supervising process that owns the configuration root
//! (for example a migration or backup tool). It is deliberately **not** reachable through
//! [`ConfigAdapter`]: use [`ConfigAdapter::revisions`] to inspect history. Two things make
//! direct store access dangerous, so it must never be used to mutate on behalf of a
//! principal: it bypasses Grants, the taint refusal and the audit Fact entirely, and the
//! exclusive root lock means a second store cannot even open the same root while the
//! Adapter is running.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;
use tokio::sync::watch;
use wrath_adapter_sdk::wrath_core::{
    monotonic_utc_now, Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, Delivery,
    DeliveryClass, EgressRule, Event, EventKind, Grant, GrantConstraints, GrantEffect, GrantTarget,
    Origin, Path, PathGlob, PrincipalId, PrincipalKind, RouteFilter, SandboxCapability, SchemaName,
    SchemaPattern, SubscriberClass, ThingId,
};

use crate::model::{scan_json_for_secrets, ConfigError, MAX_CONFIG_FILE_BYTES, MAX_REASON_LEN};
use crate::schemas::{
    config_changed_schema_name, config_management_schemas, flow_list_request_schema_name,
    flow_list_response_schema_name, flow_remove_request_schema_name,
    flow_remove_response_schema_name, flow_upsert_request_schema_name,
    flow_upsert_response_schema_name, home_get_request_schema_name, home_get_response_schema_name,
    home_set_request_schema_name, home_set_response_schema_name, origin_label,
    request_schema_names, response_schema_names, rollback_request_schema_name,
    rollback_response_schema_name, room_list_request_schema_name, room_list_response_schema_name,
    room_upsert_request_schema_name, room_upsert_response_schema_name, ConfigChanged,
    FlowListRequest, FlowListResponse, FlowRemoveRequest, FlowRemoveResponse, FlowUpsertRequest,
    FlowUpsertResponse, HomeGetRequest, HomeGetResponse, HomeSetRequest, HomeSetResponse,
    RollbackRequest, RollbackResponse, RoomListRequest, RoomListResponse, RoomUpsertRequest,
    RoomUpsertResponse, CHANGE_FLOW_REMOVE, CHANGE_FLOW_UPSERT, CHANGE_HOME_SET, CHANGE_RECONCILE,
    CHANGE_ROLLBACK, CHANGE_ROOM_UPSERT, CONFIG_FLOW_LIST_REQUEST_SCHEMA,
    CONFIG_FLOW_REMOVE_REQUEST_SCHEMA, CONFIG_FLOW_UPSERT_REQUEST_SCHEMA,
    CONFIG_HOME_GET_REQUEST_SCHEMA, CONFIG_HOME_SET_REQUEST_SCHEMA, CONFIG_ROLLBACK_REQUEST_SCHEMA,
    CONFIG_ROOM_LIST_REQUEST_SCHEMA, CONFIG_ROOM_UPSERT_REQUEST_SCHEMA,
};
use crate::store::{Actor, ConfigChange, ConfigStore, RevisionMeta};

/// Default principal and owned prefix of the configuration Adapter.
pub const CONFIG_ADAPTER_PRINCIPAL: &str = "/adapters/config";

/// Refusal message for a mutation requested by an externally tainted caller.
const TAINT_REFUSAL: &str = "refused: configuration mutations from externally tainted callers (including tainted LLM agents) are not allowed";

/// Lifetime, in seconds, of the capability token the Adapter mints to inspect its own Thing.
const OWNERSHIP_TOKEN_TTL_SECS: u64 = 30;

/// Configuration for [`ConfigAdapter`].
#[derive(Debug, Clone)]
pub struct ConfigAdapterConfig {
    /// Principal the Adapter runs as; also the owner of the mounted Thing.
    pub principal: PrincipalId,
    /// Path prefix the Adapter owns; its single Thing is mounted exactly here.
    pub owned_prefix: Path,
    /// Directory holding the configuration tree (`home.toml`, `rooms.toml`, `flows/`).
    pub root: PathBuf,
}

impl ConfigAdapterConfig {
    /// Creates a configuration with principal `/adapters/config`, owned prefix
    /// `/adapters/config` and the given configuration root.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            principal: PrincipalId::new(CONFIG_ADAPTER_PRINCIPAL)
                .expect("static config principal is valid"),
            owned_prefix: Path::new(CONFIG_ADAPTER_PRINCIPAL)
                .expect("static config owned prefix is valid"),
            root: root.into(),
        }
    }

    /// Overrides the adapter's principal and owned prefix.
    pub fn with_prefix(mut self, principal: PrincipalId, owned_prefix: Path) -> Self {
        self.principal = principal;
        self.owned_prefix = owned_prefix;
        self
    }
}

/// Removable, agent-writable modular configuration Adapter.
///
/// Opens its [`ConfigStore`] eagerly so a broken configuration root fails fast at
/// construction instead of at the first request.
pub struct ConfigAdapter {
    manifest: AdapterManifest,
    config: ConfigAdapterConfig,
    store: Arc<ConfigStore>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
    exited_tx: watch::Sender<bool>,
    exited_rx: watch::Receiver<bool>,
}

impl ConfigAdapter {
    /// Opens the [`ConfigStore`] at `config.root` (fail fast) and builds the manifest.
    ///
    /// Returns [`CoreError::Adapter`] when the configuration root cannot be opened.
    ///
    /// # Build order
    ///
    /// Construct the Adapter **after** the `wrath-core` `EventBus` exists, the way
    /// `wrath-server` and `wrath-daemon` do. The manifest's `RegisterSchema` grants are
    /// stamped with their creation time here, and `wrath-core` treats an `ExactPath`
    /// grant that predates the `/system/bus` mount as covering a newly mounted Thing, so
    /// an Adapter built before the bus would have its schema registrations downgraded to
    /// `Ask` and `run` would fail with "lacks RegisterSchema grant".
    pub fn new(config: ConfigAdapterConfig) -> Result<Self, CoreError> {
        let store = ConfigStore::open(config.root.clone()).map_err(|err| {
            CoreError::Adapter(format!("failed to open configuration store: {err}"))
        })?;
        Self::with_store(config, Arc::new(store))
    }

    /// Builds the Adapter over a [`ConfigStore`] the supervising process already opened.
    ///
    /// A root has one store (its lock file allows no second one), so a hub that keeps rooms in
    /// the same tree opens the store once and hands it here. `config.root` is informational.
    pub fn with_store(config: ConfigAdapterConfig, store: Arc<ConfigStore>) -> Result<Self, CoreError> {
        let manifest = Self::build_manifest(&config)?;
        let (ready_tx, ready_rx) = watch::channel(false);
        let (exited_tx, exited_rx) = watch::channel(false);
        Ok(Self {
            manifest,
            config,
            store,
            ready_tx,
            ready_rx,
            exited_tx,
            exited_rx,
        })
    }

    /// Returns the configuration this Adapter was built with.
    pub fn config(&self) -> &ConfigAdapterConfig {
        &self.config
    }

    /// Every published revision, oldest first. Read-only: it cannot change configuration.
    ///
    /// Runs on the blocking pool, because the store reads and parses `meta.toml` files.
    ///
    /// This is the only way to reach the store through the Adapter. [`ConfigStore`] itself
    /// stays public for a supervising process that owns the configuration root, but the
    /// exclusive advisory lock on `<root>/.lock` means a second store cannot open the same
    /// root while this Adapter is running, and direct store access bypasses Grants, the
    /// taint refusal and the audit Fact — so it must never be used to mutate configuration
    /// on behalf of a principal.
    pub async fn revisions(&self) -> Result<Vec<RevisionMeta>, CoreError> {
        self.run_blocking(|store| store.revisions())
            .await
            .map_err(CoreError::Adapter)
    }

    /// Builds the declarative [`AdapterManifest`] for `config`.
    ///
    /// Declares every schema it registers, emits and accepts, plus least-privilege bus
    /// grants: `RegisterSchema` on `/system/bus` for all seventeen schemas, `Emit` on the
    /// owned subtree for everything it emits, and `Receive` on the owned subtree for
    /// everything it accepts. All nine `Receive` grants — the eight request schemas plus the
    /// `config.changed@1` grant the restart path needs — declare `deny_tainted_llm`, so
    /// `wrath-core` refuses to deliver an `llm_derived && tainted_by_external` event to this
    /// Adapter at all (see the module documentation). The
    /// `Emit` and `RegisterSchema` grants are unconstrained. The sandbox declares no network
    /// egress, no hardware and no direct secrets: the Adapter only touches its own
    /// configuration root.
    pub fn build_manifest(config: &ConfigAdapterConfig) -> Result<AdapterManifest, CoreError> {
        let glob = owned_glob(&config.owned_prefix)?;
        let bus_path = Path::new("/system/bus").expect("static bus path is valid");

        let mut emitted = response_schema_names();
        emitted.push(config_changed_schema_name());
        let accepted = request_schema_names();

        let mut bus_grants = Vec::with_capacity(17 + emitted.len() + accepted.len() + 1);
        for name in emitted.iter().chain(accepted.iter()) {
            bus_grants.push(Grant::new(
                config.principal.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(bus_path.clone()),
                SchemaPattern::Exact(name.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        for name in &emitted {
            bus_grants.push(Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(glob.clone()),
                SchemaPattern::Exact(name.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        for name in &accepted {
            bus_grants.push(
                Grant::new(
                    config.principal.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(glob.clone()),
                    SchemaPattern::Exact(name.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                )
                // Reads included: a tainted LLM agent must never reach this Adapter at all.
                .with_constraints(GrantConstraints {
                    deny_tainted_llm: true,
                    ..GrantConstraints::default()
                }),
            );
        }
        // One extra `Receive` grant on the audit Fact schema. It is not needed to answer
        // anything: it exists because a capability session can only enumerate a Thing
        // through a `Receive` grant on a schema that Thing **emits**, and the restart path
        // has to enumerate its own Thing to prove that the path already mounted at the
        // owned prefix is owned by this Adapter. The Adapter never acts on a Fact it
        // receives, and it carries the same `deny_tainted_llm` constraint as the rest.
        bus_grants.push(
            Grant::new(
                config.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(glob.clone()),
                SchemaPattern::Exact(config_changed_schema_name()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                ..GrantConstraints::default()
            }),
        );

        let manifest = AdapterManifest {
            name: "wrath-adapter-config".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted: emitted,
            schemas_accepted: accepted,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Resolves once schemas are registered, the Thing is mounted, the handler route is
    /// subscribed and any unannounced revision has been announced.
    ///
    /// Returns [`CoreError::Adapter`] when the Adapter's `run` exits before becoming
    /// ready (for example a denied schema registration, or a configuration path already
    /// mounted by another principal), so a caller never waits forever on an Adapter that
    /// has already failed.
    pub async fn wait_ready(&self) -> Result<(), CoreError> {
        let mut ready = self.ready_rx.clone();
        let mut exited = self.exited_rx.clone();
        loop {
            if *ready.borrow() {
                return Ok(());
            }
            if *exited.borrow() {
                return Err(CoreError::Adapter(
                    "configuration adapter stopped before becoming ready".to_string(),
                ));
            }
            tokio::select! {
                changed = ready.changed() => {
                    if changed.is_err() {
                        return Err(CoreError::Adapter(
                            "configuration adapter readiness channel closed".to_string(),
                        ));
                    }
                }
                changed = exited.changed() => {
                    if changed.is_err() {
                        return Err(CoreError::Adapter(
                            "configuration adapter exit channel closed".to_string(),
                        ));
                    }
                }
            }
        }
    }

    /// Mounts the configuration Thing, tolerating a path that is already mounted (a
    /// cleanly restarted Adapter) by resolving the existing Thing through a short-lived
    /// stream token and session — and then proving that the Thing mounted there is this
    /// Adapter's own.
    ///
    /// A freshly mounted Thing is owned by the mounting adapter, so the fresh path needs no
    /// check. On the restart path the Thing was registered by an earlier run, so the
    /// Adapter opens a session scoped to its own prefix, enumerates the paths it can see
    /// and requires the resolved Thing's `owner` to be its own principal. A path mounted by
    /// another principal is refused with [`CoreError::Denied`] instead of being adopted.
    fn register_or_resolve_thing(
        ctx: &AdapterContext,
        path: &Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> Result<ThingId, CoreError> {
        match ctx.register_thing(path.clone(), schemas_emitted, schemas_accepted) {
            Ok(thing_id) => Ok(thing_id),
            Err(CoreError::PathAlreadyMounted(_)) => {
                let token = ctx.mint_stream_token(
                    GrantTarget::PathGlob(owned_glob(path)?),
                    SchemaPattern::Any,
                    OWNERSHIP_TOKEN_TTL_SECS,
                )?;
                let session = ctx.open_session(&token)?;
                let thing_id = session
                    .resolve_path(path)
                    .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
                let records = session.list_paths()?;
                let record = records
                    .iter()
                    .find(|record| record.thing_id == thing_id)
                    .ok_or_else(|| {
                        CoreError::Denied(format!(
                            "the Thing already mounted at '{path}' is not visible to this adapter, so its ownership cannot be proven; refusing to adopt it"
                        ))
                    })?;
                if record.owner.as_ref() != Some(ctx.principal()) {
                    return Err(CoreError::Denied(format!(
                        "the path '{path}' is already mounted by another principal ({}); refusing to adopt it",
                        record
                            .owner
                            .as_ref()
                            .map(|owner| owner.as_str())
                            .unwrap_or("unowned")
                    )));
                }
                Ok(thing_id)
            }
            Err(err) => Err(err),
        }
    }

    /// Runs one blocking store operation on the blocking pool.
    ///
    /// The store does atomic `fsync` writes, so it must never run on a runtime worker
    /// thread. A store error and a join error both come back as a redaction-safe
    /// message; neither can panic the Adapter.
    async fn run_blocking<T, F>(&self, work: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(Arc<ConfigStore>) -> Result<T, ConfigError> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        match tokio::task::spawn_blocking(move || work(store)).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(err.to_string()),
            Err(err) => Err(format!("configuration store task failed: {err}")),
        }
    }

    /// Answers `request` with `schema` and `response`, correlated to the request.
    fn respond<T: Serialize>(
        &self,
        ctx: &AdapterContext,
        request: &Event,
        schema: SchemaName,
        response: &T,
    ) {
        let event = Event::response_to(
            request,
            schema.clone(),
            response_payload(response),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        if let Err(err) = ctx.emit(event) {
            tracing::warn!(
                schema = %schema,
                request_id = %request.id,
                error = %err,
                "Could not answer a home layout change"
            );
        }
    }

    /// Records on disk that the audit Fact for `revision` was announced.
    ///
    /// A failure is logged and never fails or suppresses the mutation's Response: the worst
    /// case is that the next startup re-announces the revision.
    async fn mark_announced(&self, revision: u64) {
        if let Err(error) = self
            .run_blocking(move |store| store.mark_announced(revision))
            .await
        {
            tracing::warn!(
                revision,
                error = %error,
                "Could not note that a home layout change was announced"
            );
        }
    }

    /// Emits the causal `config.changed@1` audit Fact derived from `request`, and records
    /// the revision as announced before the caller receives the Response.
    ///
    /// Finishing both the emit and the `history/announced` write before sending the Response
    /// ensures that once a caller learns a mutation succeeded, its audit Fact is already on
    /// the bus and no background disk bookkeeping for that revision is still in flight.
    ///
    /// The audit trail must not depend on the derived emit succeeding. If it fails — for
    /// example because the causal hop budget ran out between delivery and now — the Fact is
    /// retried **once** as a root Fact with no causal link; the payload still carries
    /// `request_id` and `correlation_id`, so the Timeline can still join it to the Request.
    /// If that also fails the revision is left unannounced on disk, so the startup
    /// reconciler announces it. Nothing here fails or suppresses the mutation's Response.
    async fn emit_changed(&self, ctx: &AdapterContext, request: &Event, changed: ConfigChanged) {
        let revision = changed.revision;
        let payload = match serde_json::to_value(&changed) {
            Ok(payload) => payload,
            Err(err) => {
                tracing::warn!(
                    request_id = %request.id,
                    revision,
                    error = %err,
                    "Could not write down a home layout change"
                );
                return;
            }
        };
        let derived = Event::derived_from(
            request,
            request.thing_id,
            request.path.clone(),
            config_changed_schema_name(),
            payload.clone(),
            EventKind::Fact,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        let announced = match ctx.emit(derived) {
            Ok(_) => true,
            Err(err) => {
                tracing::warn!(
                    request_id = %request.id,
                    revision,
                    error = %err,
                    "Could not announce a home layout change; trying once more as the hub itself"
                );
                let root = Event::fact(
                    request.thing_id,
                    request.path.clone(),
                    config_changed_schema_name(),
                    payload,
                    ctx.principal().clone(),
                    Origin::Adapter,
                );
                match ctx.emit(root) {
                    Ok(_) => true,
                    Err(err) => {
                        tracing::error!(
                            request_id = %request.id,
                            revision,
                            error = %err,
                            "Could not announce a home layout change; it is announced when the hub next starts"
                        );
                        false
                    }
                }
            }
        };
        if announced {
            self.mark_announced(revision).await;
        }
    }

    /// Announces a head revision that was published but never announced.
    ///
    /// Called once at startup, after the Thing is mounted and the handler route is
    /// subscribed. When `head > announced` — a crash between publishing a revision and
    /// emitting its audit Fact, or an emit that failed twice — exactly one root
    /// `config.changed@1` Fact with [`CHANGE_RECONCILE`] is emitted for the head revision,
    /// and the revision is then marked announced. The actor fields are copied from the
    /// revision's own metadata, so the Timeline still names the principal that actually
    /// made the change.
    ///
    /// Never fails startup: every error is logged and the Adapter keeps serving.
    async fn reconcile_announcements(&self, ctx: &AdapterContext, thing_id: ThingId) {
        let pending = self
            .run_blocking(|store| {
                let head = store.head_revision()?;
                let announced = store.announced_revision()?;
                if head <= announced {
                    return Ok(None);
                }
                Ok(Some((head, announced, store.revision(head)?)))
            })
            .await;
        let (head, announced, meta) = match pending {
            Ok(Some(pending)) => pending,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "could not compare the head revision with the announced revision at startup"
                );
                return;
            }
        };
        let changed = ConfigChanged {
            revision: head,
            previous_revision: announced,
            change: CHANGE_RECONCILE.to_string(),
            target: None,
            changed_paths: meta.changed_paths,
            actor_principal: meta.actor_principal,
            actor_origin: meta.actor_origin,
            reason: meta.reason,
            request_id: None,
            correlation_id: None,
            rolled_back_to: meta.rolled_back_to,
            at: monotonic_utc_now().to_rfc3339(),
        };
        let payload = match serde_json::to_value(&changed) {
            Ok(payload) => payload,
            Err(err) => {
                tracing::warn!(
                    revision = head,
                    error = %err,
                    "Could not write down the home layout check"
                );
                return;
            }
        };
        let fact = Event::fact(
            thing_id,
            self.config.owned_prefix.clone(),
            config_changed_schema_name(),
            payload,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        match ctx.emit(fact) {
            Ok(_) => {
                tracing::warn!(
                    revision = head,
                    announced,
                    "announced a configuration revision that was published but never announced"
                );
                self.mark_announced(head).await;
            }
            Err(err) => tracing::error!(
                revision = head,
                error = %err,
                "failed to announce an unannounced configuration revision at startup"
            ),
        }
    }

    /// Dispatches one delivered Request.
    ///
    /// A Request whose causal hop budget is exhausted is refused without doing any work:
    /// see the module documentation. Schemas this Adapter does not own are ignored, and in
    /// practice are never delivered, because the Adapter holds no `Receive` grant for them
    /// and `wrath-core` answers them with `NoRoute`.
    async fn handle_request(&self, ctx: &AdapterContext, event: &Event) {
        if event.causality.hop_count == 0 {
            tracing::warn!(
                schema = %event.schema,
                request_id = %event.id,
                emitter = %event.emitter,
                "Refused a home layout change that came through too many steps, so it could be neither answered nor recorded"
            );
            return;
        }
        if event.schema == home_get_request_schema_name() {
            self.handle_home_get(ctx, event).await;
        } else if event.schema == home_set_request_schema_name() {
            self.handle_home_set(ctx, event).await;
        } else if event.schema == room_upsert_request_schema_name() {
            self.handle_room_upsert(ctx, event).await;
        } else if event.schema == room_list_request_schema_name() {
            self.handle_room_list(ctx, event).await;
        } else if event.schema == flow_upsert_request_schema_name() {
            self.handle_flow_upsert(ctx, event).await;
        } else if event.schema == flow_remove_request_schema_name() {
            self.handle_flow_remove(ctx, event).await;
        } else if event.schema == flow_list_request_schema_name() {
            self.handle_flow_list(ctx, event).await;
        } else if event.schema == rollback_request_schema_name() {
            self.handle_rollback(ctx, event).await;
        }
    }

    // -- reads -------------------------------------------------------------

    async fn handle_home_get(&self, ctx: &AdapterContext, event: &Event) {
        let schema = home_get_response_schema_name();
        if let Err(error) = preflight(event).await {
            return self.respond(ctx, event, schema, &home_get_failed(error));
        }
        if let Err(error) = parse_request::<HomeGetRequest>(event, CONFIG_HOME_GET_REQUEST_SCHEMA) {
            return self.respond(ctx, event, schema, &home_get_failed(error));
        }
        // Only home.toml is read: a broken rooms or routine file never hides the home.
        match self
            .run_blocking(|store| Ok((store.load_home()?, store.head_revision()?)))
            .await
        {
            Ok((home, revision)) => self.respond(
                ctx,
                event,
                schema,
                &HomeGetResponse {
                    ok: true,
                    home,
                    revision,
                    error: None,
                },
            ),
            Err(error) => self.respond(ctx, event, schema, &home_get_failed(error)),
        }
    }

    async fn handle_room_list(&self, ctx: &AdapterContext, event: &Event) {
        let schema = room_list_response_schema_name();
        if let Err(error) = preflight(event).await {
            return self.respond(ctx, event, schema, &room_list_failed(error));
        }
        if let Err(error) = parse_request::<RoomListRequest>(event, CONFIG_ROOM_LIST_REQUEST_SCHEMA)
        {
            return self.respond(ctx, event, schema, &room_list_failed(error));
        }
        // Only rooms.toml is read: a broken home or routine file never hides the rooms.
        match self
            .run_blocking(|store| Ok((store.load_rooms()?, store.head_revision()?)))
            .await
        {
            Ok((rooms, revision)) => self.respond(
                ctx,
                event,
                schema,
                &RoomListResponse {
                    ok: true,
                    rooms: rooms.rooms,
                    revision,
                    error: None,
                },
            ),
            Err(error) => self.respond(ctx, event, schema, &room_list_failed(error)),
        }
    }

    async fn handle_flow_list(&self, ctx: &AdapterContext, event: &Event) {
        let schema = flow_list_response_schema_name();
        if let Err(error) = preflight(event).await {
            return self.respond(ctx, event, schema, &flow_list_failed(error));
        }
        if let Err(error) = parse_request::<FlowListRequest>(event, CONFIG_FLOW_LIST_REQUEST_SCHEMA)
        {
            return self.respond(ctx, event, schema, &flow_list_failed(error));
        }
        // One broken routine file is left out and named; the others are listed.
        match self
            .run_blocking(|store| Ok((store.list_usable_flows()?, store.head_revision()?)))
            .await
        {
            Ok(((flows, problems), revision)) => self.respond(
                ctx,
                event,
                schema,
                &FlowListResponse {
                    ok: true,
                    flows,
                    revision,
                    error: None,
                    not_loaded: problems
                        .into_iter()
                        .map(|problem| match problem.line {
                            Some(line) => format!("{} (line {line}): {}", problem.file, problem.problem),
                            None => format!("{}: {}", problem.file, problem.problem),
                        })
                        .collect(),
                },
            ),
            Err(error) => self.respond(ctx, event, schema, &flow_list_failed(error)),
        }
    }

    // -- mutations ---------------------------------------------------------

    async fn handle_home_set(&self, ctx: &AdapterContext, event: &Event) {
        let schema = home_set_response_schema_name();
        if let Err(error) = preflight(event).await {
            return self.respond(ctx, event, schema, &home_set_failed(false, error));
        }
        let request: HomeSetRequest = match parse_request(event, CONFIG_HOME_SET_REQUEST_SCHEMA) {
            Ok(request) => request,
            Err(error) => return self.respond(ctx, event, schema, &home_set_failed(false, error)),
        };
        if event.provenance().tainted_by_external {
            return self.respond(
                ctx,
                event,
                schema,
                &home_set_failed(false, TAINT_REFUSAL.to_string()),
            );
        }
        if reason_too_long(&request.reason) {
            return self.respond(
                ctx,
                event,
                schema,
                &home_set_failed(false, reason_too_long_error()),
            );
        }

        let change = ConfigChange::SetHome(request.home);
        if request.dry_run {
            return match self
                .run_blocking(move |store| store.validate_change(&change))
                .await
            {
                Ok(()) => self.respond(
                    ctx,
                    event,
                    schema,
                    &HomeSetResponse {
                        ok: true,
                        dry_run: true,
                        revision: None,
                        changed_paths: Vec::new(),
                        kept: Vec::new(),
                        error: None,
                    },
                ),
                Err(error) => self.respond(ctx, event, schema, &home_set_failed(true, error)),
            };
        }

        let actor = actor_for(event, request.reason.clone());
        match self
            .run_blocking(move |store| store.apply(change, &actor))
            .await
        {
            Ok(applied) => {
                self.emit_changed(
                    ctx,
                    event,
                    ConfigChanged {
                        revision: applied.revision,
                        previous_revision: applied.previous_revision,
                        change: CHANGE_HOME_SET.to_string(),
                        target: None,
                        changed_paths: applied.changed_paths.clone(),
                        actor_principal: event.emitter.as_str().to_string(),
                        actor_origin: origin_label(event.provenance().origin).to_string(),
                        reason: request.reason,
                        request_id: Some(event.id.to_string()),
                        correlation_id: correlation_of(event),
                        rolled_back_to: applied.rolled_back_to,
                        at: monotonic_utc_now().to_rfc3339(),
                    },
                )
                .await;
                self.respond(
                    ctx,
                    event,
                    schema,
                    &HomeSetResponse {
                        ok: true,
                        dry_run: false,
                        revision: Some(applied.revision),
                        changed_paths: applied.changed_paths,
                        kept: applied.kept,
                        error: None,
                    },
                );
            }
            Err(error) => self.respond(ctx, event, schema, &home_set_failed(false, error)),
        }
    }

    async fn handle_room_upsert(&self, ctx: &AdapterContext, event: &Event) {
        let schema = room_upsert_response_schema_name();
        if let Err(error) = preflight(event).await {
            return self.respond(ctx, event, schema, &room_upsert_failed("", false, error));
        }
        let request: RoomUpsertRequest =
            match parse_request(event, CONFIG_ROOM_UPSERT_REQUEST_SCHEMA) {
                Ok(request) => request,
                Err(error) => {
                    return self.respond(ctx, event, schema, &room_upsert_failed("", false, error))
                }
            };
        let room_id = request.room.id.clone();
        if event.provenance().tainted_by_external {
            return self.respond(
                ctx,
                event,
                schema,
                &room_upsert_failed(&room_id, false, TAINT_REFUSAL.to_string()),
            );
        }
        if reason_too_long(&request.reason) {
            return self.respond(
                ctx,
                event,
                schema,
                &room_upsert_failed(&room_id, false, reason_too_long_error()),
            );
        }

        let change = ConfigChange::UpsertRoom(request.room);
        if request.dry_run {
            return match self
                .run_blocking(move |store| store.validate_change(&change))
                .await
            {
                Ok(()) => self.respond(
                    ctx,
                    event,
                    schema,
                    &RoomUpsertResponse {
                        ok: true,
                        dry_run: true,
                        revision: None,
                        changed_paths: Vec::new(),
                        kept: Vec::new(),
                        room_id,
                        error: None,
                    },
                ),
                Err(error) => self.respond(
                    ctx,
                    event,
                    schema,
                    &room_upsert_failed(&room_id, true, error),
                ),
            };
        }

        let actor = actor_for(event, request.reason.clone());
        match self
            .run_blocking(move |store| store.apply(change, &actor))
            .await
        {
            Ok(applied) => {
                self.emit_changed(
                    ctx,
                    event,
                    ConfigChanged {
                        revision: applied.revision,
                        previous_revision: applied.previous_revision,
                        change: CHANGE_ROOM_UPSERT.to_string(),
                        target: Some(room_id.clone()),
                        changed_paths: applied.changed_paths.clone(),
                        actor_principal: event.emitter.as_str().to_string(),
                        actor_origin: origin_label(event.provenance().origin).to_string(),
                        reason: request.reason,
                        request_id: Some(event.id.to_string()),
                        correlation_id: correlation_of(event),
                        rolled_back_to: applied.rolled_back_to,
                        at: monotonic_utc_now().to_rfc3339(),
                    },
                )
                .await;
                self.respond(
                    ctx,
                    event,
                    schema,
                    &RoomUpsertResponse {
                        ok: true,
                        dry_run: false,
                        revision: Some(applied.revision),
                        changed_paths: applied.changed_paths,
                        kept: applied.kept,
                        room_id,
                        error: None,
                    },
                );
            }
            Err(error) => self.respond(
                ctx,
                event,
                schema,
                &room_upsert_failed(&room_id, false, error),
            ),
        }
    }

    async fn handle_flow_upsert(&self, ctx: &AdapterContext, event: &Event) {
        let schema = flow_upsert_response_schema_name();
        if let Err(error) = preflight(event).await {
            return self.respond(ctx, event, schema, &flow_upsert_failed("", false, error));
        }
        let request: FlowUpsertRequest =
            match parse_request(event, CONFIG_FLOW_UPSERT_REQUEST_SCHEMA) {
                Ok(request) => request,
                Err(error) => {
                    return self.respond(ctx, event, schema, &flow_upsert_failed("", false, error))
                }
            };
        let flow_id = request.flow.id.clone();
        if event.provenance().tainted_by_external {
            return self.respond(
                ctx,
                event,
                schema,
                &flow_upsert_failed(&flow_id, false, TAINT_REFUSAL.to_string()),
            );
        }
        if reason_too_long(&request.reason) {
            return self.respond(
                ctx,
                event,
                schema,
                &flow_upsert_failed(&flow_id, false, reason_too_long_error()),
            );
        }

        let change = ConfigChange::UpsertFlow(request.flow);
        if request.dry_run {
            return match self
                .run_blocking(move |store| store.validate_change(&change))
                .await
            {
                Ok(()) => self.respond(
                    ctx,
                    event,
                    schema,
                    &FlowUpsertResponse {
                        ok: true,
                        dry_run: true,
                        revision: None,
                        changed_paths: Vec::new(),
                        kept: Vec::new(),
                        flow_id,
                        error: None,
                    },
                ),
                Err(error) => self.respond(
                    ctx,
                    event,
                    schema,
                    &flow_upsert_failed(&flow_id, true, error),
                ),
            };
        }

        let actor = actor_for(event, request.reason.clone());
        match self
            .run_blocking(move |store| store.apply(change, &actor))
            .await
        {
            Ok(applied) => {
                self.emit_changed(
                    ctx,
                    event,
                    ConfigChanged {
                        revision: applied.revision,
                        previous_revision: applied.previous_revision,
                        change: CHANGE_FLOW_UPSERT.to_string(),
                        target: Some(flow_id.clone()),
                        changed_paths: applied.changed_paths.clone(),
                        actor_principal: event.emitter.as_str().to_string(),
                        actor_origin: origin_label(event.provenance().origin).to_string(),
                        reason: request.reason,
                        request_id: Some(event.id.to_string()),
                        correlation_id: correlation_of(event),
                        rolled_back_to: applied.rolled_back_to,
                        at: monotonic_utc_now().to_rfc3339(),
                    },
                )
                .await;
                self.respond(
                    ctx,
                    event,
                    schema,
                    &FlowUpsertResponse {
                        ok: true,
                        dry_run: false,
                        revision: Some(applied.revision),
                        changed_paths: applied.changed_paths,
                        kept: applied.kept,
                        flow_id,
                        error: None,
                    },
                );
            }
            Err(error) => self.respond(
                ctx,
                event,
                schema,
                &flow_upsert_failed(&flow_id, false, error),
            ),
        }
    }

    async fn handle_flow_remove(&self, ctx: &AdapterContext, event: &Event) {
        let schema = flow_remove_response_schema_name();
        if let Err(error) = preflight(event).await {
            return self.respond(ctx, event, schema, &flow_remove_failed("", false, error));
        }
        let request: FlowRemoveRequest =
            match parse_request(event, CONFIG_FLOW_REMOVE_REQUEST_SCHEMA) {
                Ok(request) => request,
                Err(error) => {
                    return self.respond(ctx, event, schema, &flow_remove_failed("", false, error))
                }
            };
        let id = request.id.clone();
        if event.provenance().tainted_by_external {
            return self.respond(
                ctx,
                event,
                schema,
                &flow_remove_failed(&id, false, TAINT_REFUSAL.to_string()),
            );
        }
        if reason_too_long(&request.reason) {
            return self.respond(
                ctx,
                event,
                schema,
                &flow_remove_failed(&id, false, reason_too_long_error()),
            );
        }

        let change = ConfigChange::RemoveFlow { id: id.clone() };
        if request.dry_run {
            return match self
                .run_blocking(move |store| store.validate_change(&change))
                .await
            {
                Ok(()) => self.respond(
                    ctx,
                    event,
                    schema,
                    &FlowRemoveResponse {
                        ok: true,
                        dry_run: true,
                        revision: None,
                        changed_paths: Vec::new(),
                        kept: Vec::new(),
                        id,
                        removed: false,
                        error: None,
                    },
                ),
                Err(error) => {
                    self.respond(ctx, event, schema, &flow_remove_failed(&id, true, error))
                }
            };
        }

        let actor = actor_for(event, request.reason.clone());
        match self
            .run_blocking(move |store| store.apply(change, &actor))
            .await
        {
            Ok(applied) => {
                let removed = !applied.changed_paths.is_empty();
                self.emit_changed(
                    ctx,
                    event,
                    ConfigChanged {
                        revision: applied.revision,
                        previous_revision: applied.previous_revision,
                        change: CHANGE_FLOW_REMOVE.to_string(),
                        target: Some(id.clone()),
                        changed_paths: applied.changed_paths.clone(),
                        actor_principal: event.emitter.as_str().to_string(),
                        actor_origin: origin_label(event.provenance().origin).to_string(),
                        reason: request.reason,
                        request_id: Some(event.id.to_string()),
                        correlation_id: correlation_of(event),
                        rolled_back_to: applied.rolled_back_to,
                        at: monotonic_utc_now().to_rfc3339(),
                    },
                )
                .await;
                self.respond(
                    ctx,
                    event,
                    schema,
                    &FlowRemoveResponse {
                        ok: true,
                        dry_run: false,
                        revision: Some(applied.revision),
                        changed_paths: applied.changed_paths,
                        kept: applied.kept,
                        id,
                        // A no-op publishes nothing, so nothing was deleted.
                        removed,
                        error: None,
                    },
                );
            }
            Err(error) => self.respond(ctx, event, schema, &flow_remove_failed(&id, false, error)),
        }
    }

    async fn handle_rollback(&self, ctx: &AdapterContext, event: &Event) {
        let schema = rollback_response_schema_name();
        if let Err(error) = preflight(event).await {
            return self.respond(ctx, event, schema, &rollback_failed(false, error));
        }
        let request: RollbackRequest = match parse_request(event, CONFIG_ROLLBACK_REQUEST_SCHEMA) {
            Ok(request) => request,
            Err(error) => return self.respond(ctx, event, schema, &rollback_failed(false, error)),
        };
        if event.provenance().tainted_by_external {
            return self.respond(
                ctx,
                event,
                schema,
                &rollback_failed(false, TAINT_REFUSAL.to_string()),
            );
        }
        if reason_too_long(&request.reason) {
            return self.respond(
                ctx,
                event,
                schema,
                &rollback_failed(false, reason_too_long_error()),
            );
        }

        let revision = request.revision;
        if request.dry_run {
            // A dry run must prove that the revision can actually be restored, not just
            // that its metadata exists: the snapshot is re-read and re-validated.
            return match self
                .run_blocking(move |store| store.validate_rollback(revision))
                .await
            {
                Ok(()) => self.respond(
                    ctx,
                    event,
                    schema,
                    &RollbackResponse {
                        ok: true,
                        dry_run: true,
                        revision: None,
                        rolled_back_to: None,
                        changed_paths: Vec::new(),
                        kept: Vec::new(),
                        error: None,
                    },
                ),
                Err(error) => self.respond(ctx, event, schema, &rollback_failed(true, error)),
            };
        }

        let actor = actor_for(event, request.reason.clone());
        match self
            .run_blocking(move |store| store.rollback(revision, &actor))
            .await
        {
            Ok(applied) => {
                self.emit_changed(
                    ctx,
                    event,
                    ConfigChanged {
                        revision: applied.revision,
                        previous_revision: applied.previous_revision,
                        change: CHANGE_ROLLBACK.to_string(),
                        target: None,
                        changed_paths: applied.changed_paths.clone(),
                        actor_principal: event.emitter.as_str().to_string(),
                        actor_origin: origin_label(event.provenance().origin).to_string(),
                        reason: request.reason,
                        request_id: Some(event.id.to_string()),
                        correlation_id: correlation_of(event),
                        rolled_back_to: applied.rolled_back_to,
                        at: monotonic_utc_now().to_rfc3339(),
                    },
                )
                .await;
                self.respond(
                    ctx,
                    event,
                    schema,
                    &RollbackResponse {
                        ok: true,
                        dry_run: false,
                        revision: Some(applied.revision),
                        rolled_back_to: applied.rolled_back_to,
                        changed_paths: applied.changed_paths,
                        kept: applied.kept,
                        error: None,
                    },
                );
            }
            Err(error) => self.respond(ctx, event, schema, &rollback_failed(false, error)),
        }
    }
}

#[async_trait]
impl Adapter for ConfigAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let outcome = self.serve(ctx, shutdown).await;
        // Always publish the exit, so `wait_ready` fails fast instead of hanging when
        // startup failed (for example a denied schema registration).
        let _ = self.exited_tx.send(true);
        outcome
    }
}

impl ConfigAdapter {
    /// The body of [`Adapter::run`]: register, mount, subscribe, then serve until shutdown.
    async fn serve(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        for schema in config_management_schemas() {
            ctx.register_schema(schema)?;
        }

        let mut schemas_emitted = response_schema_names();
        schemas_emitted.push(config_changed_schema_name());
        let schemas_accepted = request_schema_names();
        let thing_id = Self::register_or_resolve_thing(
            &ctx,
            &self.config.owned_prefix,
            schemas_emitted,
            schemas_accepted,
        )?;

        // Active handler route: this route is what makes the Adapter the owner that can
        // answer configuration Requests.
        let sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(self.config.owned_prefix.clone()),
                SchemaPattern::Any,
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 128 },
        );

        tracing::debug!(
            thing_id = %thing_id,
            owned_prefix = %self.config.owned_prefix,
            "configuration adapter mounted"
        );

        // A revision published by a previous run whose audit Fact never reached the bus is
        // announced now, before anyone is told the Adapter is ready.
        self.reconcile_announcements(&ctx, thing_id).await;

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
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let Delivery { event, ack } = delivery;
                    if matches!(event.kind, EventKind::Request { .. }) {
                        self.handle_request(&ctx, &event).await;
                    }
                    if let Some(ack) = ack {
                        ack.ack();
                    }
                }
            }
        }

        let _ = self.ready_tx.send(false);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The path glob covering the Adapter's owned subtree, `Any` when it owns the root.
fn owned_glob(owned_prefix: &Path) -> Result<PathGlob, CoreError> {
    if owned_prefix.as_str() == "/" {
        Ok(PathGlob::any())
    } else {
        PathGlob::new(format!("{}/**", owned_prefix.as_str()))
    }
}

/// Whether a request payload is too large to look at.
///
/// The limit is [`MAX_CONFIG_FILE_BYTES`], the same cap the store puts on one
/// configuration file, so a single Request cannot make the Adapter scan or parse an
/// unbounded document. The check is on the serialised size, so it is cheap and exact:
/// a payload of exactly the limit passes, one byte more fails. A payload that cannot be
/// serialised at all is treated as too large.
fn payload_too_large(payload: &serde_json::Value) -> bool {
    match serde_json::to_vec(payload) {
        Ok(bytes) => bytes.len() as u64 > MAX_CONFIG_FILE_BYTES,
        Err(_) => true,
    }
}

/// The refusal message for an oversized payload. Names the limit, never the payload.
fn payload_too_large_error() -> String {
    format!("refused: the request payload is larger than the {MAX_CONFIG_FILE_BYTES} byte limit")
}

/// Whether an audit `reason` is longer than [`MAX_REASON_LEN`] characters.
///
/// Counted in characters, not bytes. A reason of exactly the limit passes; one character
/// more fails. `None` always passes.
fn reason_too_long(reason: &Option<String>) -> bool {
    reason
        .as_ref()
        .is_some_and(|reason| reason.chars().count() > MAX_REASON_LEN)
}

/// The refusal message for an over-long reason. Names the limit, never the reason.
fn reason_too_long_error() -> String {
    format!("refused: the reason is longer than the {MAX_REASON_LEN} character limit")
}

/// Scans a raw request payload for plaintext secrets before anything else touches it.
///
/// Runs on the blocking pool: the scanner is a regex walk over the whole payload, and a
/// payload at the size limit must not occupy a runtime worker.
///
/// This is a paste guard, not a proof that no secret reached the bus: the Request was
/// already fanned out by the time the Adapter sees it. What it does guarantee is that a
/// raw token — or a token wrapped in a `${ENV_VAR}` / `secret://` reference — is refused
/// before it can be written to the configuration tree.
///
/// [`ConfigError`] never carries a rejected value, so the message is safe to send back on
/// the bus.
async fn scan_payload(event: &Event) -> Result<(), String> {
    let payload = event.payload.clone();
    match tokio::task::spawn_blocking(move || scan_json_for_secrets(&payload)).await {
        Ok(result) => result.map_err(|err| err.to_string()),
        Err(err) => Err(format!("secret scan task failed: {err}")),
    }
}

/// The checks every Request passes before it is parsed: the size cap, then the secret
/// scan.
async fn preflight(event: &Event) -> Result<(), String> {
    if payload_too_large(&event.payload) {
        return Err(payload_too_large_error());
    }
    scan_payload(event).await
}

/// Parses a request payload, naming the schema in the failure message.
///
/// The message is built from [`serde_json::Error::classify`], [`serde_json::Error::line`]
/// and [`serde_json::Error::column`] only. serde_json's own `Display` is deliberately not
/// used: it echoes the offending key or value (for example ``unknown variant
/// `MyP@ssw0rd` ``), and a Response must never carry a payload value back to a caller. The
/// payload is parsed from an already-decoded [`serde_json::Value`], so `line` and `column`
/// are `0` for every failure; they are reported so the message shape never has to change
/// if the parse ever moves to raw bytes.
fn parse_request<T: DeserializeOwned>(event: &Event, schema: &str) -> Result<T, String> {
    serde_json::from_value(event.payload.clone()).map_err(|err| {
        format!(
            "invalid {schema} payload ({} at line {} column {})",
            json_error_kind(&err),
            err.line(),
            err.column()
        )
    })
}

/// Names the [`serde_json::error::Category`] of a parse failure without echoing anything
/// from the payload.
fn json_error_kind(err: &serde_json::Error) -> &'static str {
    match err.classify() {
        serde_json::error::Category::Io => "io error",
        serde_json::error::Category::Syntax => "syntax error",
        serde_json::error::Category::Data => "data error",
        serde_json::error::Category::Eof => "unexpected end of input",
    }
}

/// Builds the [`Actor`] recorded in the revision metadata and the audit Fact.
fn actor_for(event: &Event, reason: Option<String>) -> Actor {
    Actor::new(
        event.emitter.as_str(),
        origin_label(event.provenance().origin),
        reason,
    )
}

/// Renders the correlation id of a Request, when the event is one.
fn correlation_of(event: &Event) -> Option<String> {
    match &event.kind {
        EventKind::Request { correlation_id, .. } => Some(correlation_id.to_string()),
        _ => None,
    }
}

/// Serialises a response payload, degrading to a failure payload instead of panicking.
fn response_payload<T: Serialize>(response: &T) -> serde_json::Value {
    match serde_json::to_value(response) {
        Ok(payload) => payload,
        Err(err) => {
            tracing::error!(
                error = %err,
                "Could not write down the answer to a home layout change"
            );
            json!({
                "ok": false,
                "error": "internal error: response payload could not be serialised"
            })
        }
    }
}

fn home_get_failed(error: String) -> HomeGetResponse {
    HomeGetResponse {
        ok: false,
        home: None,
        revision: 0,
        error: Some(error),
    }
}

fn room_list_failed(error: String) -> RoomListResponse {
    RoomListResponse {
        ok: false,
        rooms: Vec::new(),
        revision: 0,
        error: Some(error),
    }
}

fn flow_list_failed(error: String) -> FlowListResponse {
    FlowListResponse {
        not_loaded: Vec::new(),
        ok: false,
        flows: Vec::new(),
        revision: 0,
        error: Some(error),
    }
}

fn home_set_failed(dry_run: bool, error: String) -> HomeSetResponse {
    HomeSetResponse {
        ok: false,
        dry_run,
        revision: None,
        changed_paths: Vec::new(),
        kept: Vec::new(),
        error: Some(error),
    }
}

fn room_upsert_failed(room_id: &str, dry_run: bool, error: String) -> RoomUpsertResponse {
    RoomUpsertResponse {
        ok: false,
        dry_run,
        revision: None,
        changed_paths: Vec::new(),
        kept: Vec::new(),
        room_id: room_id.to_string(),
        error: Some(error),
    }
}

fn flow_upsert_failed(flow_id: &str, dry_run: bool, error: String) -> FlowUpsertResponse {
    FlowUpsertResponse {
        ok: false,
        dry_run,
        revision: None,
        changed_paths: Vec::new(),
        kept: Vec::new(),
        flow_id: flow_id.to_string(),
        error: Some(error),
    }
}

fn flow_remove_failed(id: &str, dry_run: bool, error: String) -> FlowRemoveResponse {
    FlowRemoveResponse {
        ok: false,
        dry_run,
        revision: None,
        changed_paths: Vec::new(),
        kept: Vec::new(),
        id: id.to_string(),
        removed: false,
        error: Some(error),
    }
}

fn rollback_failed(dry_run: bool, error: String) -> RollbackResponse {
    RollbackResponse {
        ok: false,
        dry_run,
        revision: None,
        rolled_back_to: None,
        changed_paths: Vec::new(),
        kept: Vec::new(),
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FlowConfig, FlowEmit, FlowTrigger, HomeConfig, Room};
    use crate::schemas::{
        mutation_request_schema_names, read_request_schema_names, response_schema_names,
    };
    use std::collections::BTreeSet;
    use std::time::Duration;
    use wrath_adapter_sdk::TestHarness;
    use wrath_adapter_sdk::wrath_core::Causality;

    fn request_event(schema: SchemaName, payload: serde_json::Value) -> Event {
        Event::request(
            ThingId::mint(),
            Path::new(CONFIG_ADAPTER_PRINCIPAL).expect("static prefix is valid"),
            schema,
            payload,
            5_000,
            PrincipalId::root(),
            Origin::Human,
        )
    }

    fn manifest() -> AdapterManifest {
        let dir = tempfile::tempdir().expect("temp dir");
        ConfigAdapter::build_manifest(&ConfigAdapterConfig::new(dir.path())).expect("manifest")
    }

    #[test]
    fn new_opens_a_store_and_builds_a_valid_manifest() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = ConfigAdapterConfig::new(dir.path());
        assert_eq!(config.principal.as_str(), CONFIG_ADAPTER_PRINCIPAL);
        assert_eq!(config.owned_prefix.as_str(), CONFIG_ADAPTER_PRINCIPAL);

        let manifest = ConfigAdapter::build_manifest(&config).expect("manifest validates");
        assert_eq!(manifest.name, "wrath-adapter-config");
        assert_eq!(manifest.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(manifest.principal_kind, PrincipalKind::Adapter);
        assert_eq!(manifest.subscriber_class, SubscriberClass::Standard);
        assert!(!manifest.is_policy_adapter);
        assert_eq!(manifest.owned_prefix, config.owned_prefix);
        assert_eq!(manifest.schemas_accepted, request_schema_names());
        assert_eq!(manifest.schemas_emitted.len(), 9);
        assert!(manifest
            .schemas_emitted
            .contains(&config_changed_schema_name()));
        assert_eq!(
            manifest.sandbox,
            vec![SandboxCapability::Egress(EgressRule::None)]
        );

        let adapter = ConfigAdapter::new(config).expect("adapter builds");
        assert_eq!(adapter.manifest().name, "wrath-adapter-config");
        assert_eq!(adapter.config().root, dir.path());
    }

    #[test]
    fn manifest_declares_one_register_grant_per_schema_plus_emit_and_receive() {
        let manifest = manifest();

        let registered: BTreeSet<SchemaName> = manifest
            .bus_grants
            .iter()
            .filter(|grant| grant.action == BusAction::RegisterSchema)
            .map(|grant| match &grant.schema {
                SchemaPattern::Exact(name) => name.clone(),
                other => panic!("expected an exact schema pattern, got {other:?}"),
            })
            .collect();
        assert_eq!(registered.len(), 17);

        let emitted = manifest
            .bus_grants
            .iter()
            .filter(|grant| grant.action == BusAction::Emit)
            .count();
        let received = manifest
            .bus_grants
            .iter()
            .filter(|grant| grant.action == BusAction::Receive)
            .count();
        assert_eq!(emitted, 9);
        // The eight request schemas, plus the audit Fact schema the restart path needs in
        // order to enumerate its own Thing.
        assert_eq!(received, 9);
        assert_eq!(manifest.bus_grants.len(), 17 + 9 + 9);

        for grant in &manifest.bus_grants {
            assert_eq!(grant.principal, manifest.principal);
            assert_eq!(grant.effect, GrantEffect::Allow);
            assert_eq!(grant.issued_by, PrincipalId::root());
        }
        for grant in manifest
            .bus_grants
            .iter()
            .filter(|grant| grant.action != BusAction::RegisterSchema)
        {
            match &grant.target {
                GrantTarget::PathGlob(glob) => {
                    assert_eq!(glob.as_str(), "/adapters/config/**");
                }
                other => panic!("expected a path glob, got {other:?}"),
            }
        }
    }

    #[test]
    fn manifest_tracks_the_critical_mutation_split() {
        let manifest = manifest();
        let accepted: BTreeSet<SchemaName> = manifest.schemas_accepted.iter().cloned().collect();
        for name in mutation_request_schema_names() {
            assert!(accepted.contains(&name), "{name} must be accepted");
        }
        for name in read_request_schema_names() {
            assert!(accepted.contains(&name), "{name} must be accepted");
        }
        assert_eq!(accepted.len(), 8);
        for name in response_schema_names() {
            assert!(manifest.schemas_emitted.contains(&name));
        }
    }

    #[test]
    fn every_receive_grant_denies_tainted_llm_and_no_other_grant_does() {
        let manifest = manifest();
        manifest.validate().expect("the manifest still validates");

        let mutations: BTreeSet<SchemaName> = mutation_request_schema_names().into_iter().collect();
        let reads: BTreeSet<SchemaName> = read_request_schema_names().into_iter().collect();
        assert_eq!(mutations.len(), 5);
        assert_eq!(reads.len(), 3);

        let mut denied = 0usize;
        for grant in &manifest.bus_grants {
            let name = match &grant.schema {
                SchemaPattern::Exact(name) => name.clone(),
                other => panic!("expected an exact schema pattern, got {other:?}"),
            };
            if grant.action == BusAction::Receive {
                assert!(
                    grant.constraints.deny_tainted_llm,
                    "the Receive grant for {name} must deny a tainted LLM: being delivered a \
                     tainted event session-taints the adapter"
                );
                denied += 1;
            } else {
                assert!(
                    !grant.constraints.deny_tainted_llm,
                    "the {:?} grant for {name} must stay unconstrained",
                    grant.action
                );
            }
        }
        assert_eq!(
            denied, 9,
            "all nine Receive grants deny it: eight request schemas plus config.changed@1"
        );
    }

    #[test]
    fn with_prefix_overrides_principal_and_owned_prefix() {
        let dir = tempfile::tempdir().expect("temp dir");
        let principal = PrincipalId::new("/adapters/config-alt").expect("valid principal");
        let prefix = Path::new("/adapters/config-alt").expect("valid prefix");
        let config = ConfigAdapterConfig::new(dir.path()).with_prefix(principal.clone(), prefix);
        assert_eq!(config.principal, principal);
        assert_eq!(config.owned_prefix.as_str(), "/adapters/config-alt");

        let manifest = ConfigAdapter::build_manifest(&config).expect("manifest validates");
        assert_eq!(manifest.principal, principal);
        assert_eq!(manifest.owned_prefix.as_str(), "/adapters/config-alt");
    }

    #[test]
    fn owned_glob_covers_the_subtree_and_degrades_to_any_at_the_root() {
        let prefix = Path::new("/adapters/config").expect("valid prefix");
        assert_eq!(
            owned_glob(&prefix).expect("glob").as_str(),
            "/adapters/config/**"
        );
        let root = Path::new("/").expect("the root path is valid");
        assert_eq!(owned_glob(&root).expect("glob").as_str(), "/**");
    }

    #[tokio::test]
    async fn revisions_lists_every_published_revision_oldest_first() {
        let dir = tempfile::tempdir().expect("temp dir");
        let actor = Actor::new("test-principal", "human", Some("unit test".to_string()));
        let rolled;
        {
            let store = ConfigStore::open(dir.path()).expect("store opens");
            let baseline = store.snapshot().expect("baseline snapshot");
            assert_eq!(baseline.revision, 0);
            assert_eq!(baseline.home, None);

            let applied = store
                .apply(
                    ConfigChange::SetHome(HomeConfig::new("Example Home")),
                    &actor,
                )
                .expect("home applies");
            assert_eq!(applied.revision, 1);
            assert_eq!(applied.previous_revision, 0);
            assert!(!applied.changed_paths.is_empty());

            let applied_room = store
                .apply(ConfigChange::UpsertRoom(Room::new("hall", "Hall")), &actor)
                .expect("room applies");
            assert_eq!(applied_room.revision, 2);

            let flow = FlowConfig::new(
                "evening-lights",
                FlowTrigger {
                    path_glob: "/things/hall-lamp/**".to_string(),
                    schema: "reading@1".to_string(),
                },
                vec![FlowEmit {
                    target_path: "/things/hall-lamp".to_string(),
                    schema: "command@1".to_string(),
                    deadline_ms: None,
                    payload: None,
                }],
            );
            let applied_flow = store
                .apply(ConfigChange::UpsertFlow(flow), &actor)
                .expect("flow applies");
            assert_eq!(applied_flow.revision, 3);

            let snapshot = store.snapshot().expect("snapshot");
            assert_eq!(snapshot.revision, 3);
            assert_eq!(snapshot.rooms.rooms.len(), 1);
            assert_eq!(snapshot.flows.len(), 1);

            // A dry run through the store writes nothing and publishes no revision.
            store
                .validate_change(&ConfigChange::RemoveFlow {
                    id: "evening-lights".to_string(),
                })
                .expect("dry run validates");
            assert_eq!(store.snapshot().expect("snapshot").revision, 3);

            rolled = store.rollback(1, &actor).expect("rollback");
            assert_eq!(rolled.rolled_back_to, Some(1));
            let snapshot = store.snapshot().expect("snapshot");
            assert_eq!(snapshot.revision, rolled.revision);
            assert_eq!(snapshot.rooms.rooms.len(), 0);
            assert_eq!(snapshot.flows.len(), 0);
        }

        // The store must be dropped before the Adapter opens the same root: the root lock
        // is exclusive.
        let adapter =
            ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())).expect("adapter builds");
        let revisions = adapter.revisions().await.expect("revisions");
        let numbers: Vec<u64> = revisions.iter().map(|meta| meta.revision).collect();
        assert_eq!(numbers, vec![0, 1, 2, 3, rolled.revision]);
        for meta in revisions.iter().skip(1) {
            assert_eq!(meta.actor_principal, "test-principal");
            assert_eq!(meta.actor_origin, "human");
        }
        assert_eq!(
            revisions.last().and_then(|meta| meta.rolled_back_to),
            Some(1)
        );
    }

    #[test]
    fn a_second_store_cannot_open_a_root_the_adapter_holds() {
        let dir = tempfile::tempdir().expect("temp dir");
        let _adapter =
            ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())).expect("adapter builds");
        assert!(
            ConfigStore::open(dir.path()).is_err(),
            "the exclusive root lock must refuse a second store on the same root"
        );
    }

    #[tokio::test]
    async fn secret_payloads_are_refused_without_echoing_the_value() {
        let event = request_event(
            home_set_request_schema_name(),
            json!({
                "home": { "name": "sk-test-EXAMPLE0000000000000000" }
            }),
        );
        let error = scan_payload(&event)
            .await
            .expect_err("a raw token must be refused");
        assert!(
            !error.contains("sk-test-EXAMPLE"),
            "the refusal must not echo the rejected value: {error}"
        );
        assert!(error.contains("home.name"), "the key path is reported");
    }

    #[tokio::test]
    async fn clean_payloads_pass_the_secret_scan() {
        let event = request_event(
            home_set_request_schema_name(),
            json!({ "home": { "name": "Example Home" }, "reason": "renaming" }),
        );
        assert!(scan_payload(&event).await.is_ok());
    }

    #[test]
    fn malformed_payloads_name_the_schema_without_echoing_the_payload() {
        let event = request_event(home_set_request_schema_name(), json!({ "home": {} }));
        let error = parse_request::<HomeSetRequest>(&event, CONFIG_HOME_SET_REQUEST_SCHEMA)
            .expect_err("a missing field must fail");
        assert!(
            error.starts_with("invalid config.home.set.request@1 payload ("),
            "the refusal must name the schema: {error}"
        );
        assert!(
            error.ends_with(')'),
            "the refusal must carry only the error class and position: {error}"
        );

        // An unknown enum variant: serde_json's own Display would echo the offending value,
        // so the refusal must be built from the error class and position only.
        let event = request_event(
            home_set_request_schema_name(),
            json!({
                "home": { "name": "x", "temperature_unit": "MyP@ssw0rd" }
            }),
        );
        let error = parse_request::<HomeSetRequest>(&event, CONFIG_HOME_SET_REQUEST_SCHEMA)
            .expect_err("an unknown variant must fail");
        for needle in ["MyP@ssw0rd", "temperature_unit", "unknown variant", "\"x\""] {
            assert!(
                !error.contains(needle),
                "the refusal must not echo {needle:?} from the payload: {error}"
            );
        }
        assert!(
            error.starts_with("invalid config.home.set.request@1 payload (data error at line "),
            "the refusal must name the schema and the error class: {error}"
        );

        let event = request_event(home_get_request_schema_name(), json!({ "id": "hall" }));
        assert!(parse_request::<HomeGetRequest>(&event, CONFIG_HOME_GET_REQUEST_SCHEMA).is_err());
    }

    #[test]
    fn payload_size_limit_is_enforced_exactly_at_the_boundary() {
        // `{"pad":"…"}` is ten bytes of framing around the padding.
        let payload_of_len = |len: usize| json!({ "pad": "a".repeat(len - 10) });
        let limit = MAX_CONFIG_FILE_BYTES as usize;

        let at_limit = payload_of_len(limit);
        assert_eq!(
            serde_json::to_vec(&at_limit).expect("serialises").len(),
            limit
        );
        assert!(!payload_too_large(&at_limit), "exactly at the limit passes");

        let over_limit = payload_of_len(limit + 1);
        assert_eq!(
            serde_json::to_vec(&over_limit).expect("serialises").len(),
            limit + 1
        );
        assert!(payload_too_large(&over_limit), "one byte over fails");

        assert!(!payload_too_large(&json!({})));
        assert!(!payload_too_large(
            &json!({ "home": { "name": "Example" } })
        ));

        let error = payload_too_large_error();
        assert!(error.contains(&MAX_CONFIG_FILE_BYTES.to_string()));
        assert!(error.starts_with("refused:"));
    }

    #[test]
    fn reason_length_limit_is_enforced_exactly_at_the_boundary() {
        assert!(!reason_too_long(&None));
        assert!(!reason_too_long(&Some(String::new())));
        assert!(!reason_too_long(&Some("a".repeat(MAX_REASON_LEN))));
        assert!(reason_too_long(&Some("a".repeat(MAX_REASON_LEN + 1))));
        // Counted in characters, not bytes.
        assert!(!reason_too_long(&Some("é".repeat(MAX_REASON_LEN))));
        assert!(reason_too_long(&Some("é".repeat(MAX_REASON_LEN + 1))));

        let error = reason_too_long_error();
        assert!(error.contains(&MAX_REASON_LEN.to_string()));
        assert!(error.starts_with("refused:"));
    }

    #[test]
    fn actor_records_the_emitter_and_origin_label() {
        let event = request_event(home_set_request_schema_name(), json!({}));
        let actor = actor_for(&event, Some("because".to_string()));
        assert_eq!(actor.principal, PrincipalId::root().as_str());
        assert_eq!(actor.origin, "human");
        assert_eq!(actor.reason.as_deref(), Some("because"));
    }

    #[test]
    fn correlation_is_only_rendered_for_requests() {
        let request = request_event(home_get_request_schema_name(), json!({}));
        assert!(correlation_of(&request).is_some());

        let fact = Event::fact(
            ThingId::mint(),
            request.path.clone(),
            config_changed_schema_name(),
            json!({}),
            PrincipalId::root(),
            Origin::Adapter,
        );
        assert_eq!(correlation_of(&fact), None);
    }

    #[test]
    fn failure_responses_are_zeroed_and_carry_the_error() {
        let response = home_set_failed(false, "boom".to_string());
        assert!(!response.ok);
        assert!(!response.dry_run);
        assert_eq!(response.revision, None);
        assert!(response.changed_paths.is_empty());
        assert_eq!(response.error.as_deref(), Some("boom"));

        let response = room_upsert_failed("hall", true, "boom".to_string());
        assert!(!response.ok);
        assert!(response.dry_run);
        assert_eq!(response.room_id, "hall");

        let response = flow_remove_failed("", false, "boom".to_string());
        assert!(!response.removed);
        assert_eq!(response.id, "");

        let response = rollback_failed(true, "boom".to_string());
        assert_eq!(response.rolled_back_to, None);

        let response = home_get_failed("boom".to_string());
        assert_eq!(response.revision, 0);
        assert_eq!(response.home, None);
    }

    // -- bus-level behaviour ------------------------------------------------

    /// How long to wait for an event that must arrive.
    const WAIT: Duration = Duration::from_secs(2);
    /// How long to wait before concluding that an event must never arrive.
    const QUIET: Duration = Duration::from_millis(200);

    fn config_path() -> Path {
        Path::new(CONFIG_ADAPTER_PRINCIPAL).expect("static prefix is valid")
    }

    fn config_principal() -> PrincipalId {
        PrincipalId::new(CONFIG_ADAPTER_PRINCIPAL).expect("static principal is valid")
    }

    /// Pins the `Critical` mutation grants, the way an operator has to.
    fn pin_mutations(harness: &TestHarness, thing_id: ThingId) {
        for schema in mutation_request_schema_names() {
            harness
                .pin_thing(
                    &config_principal(),
                    BusAction::Receive,
                    thing_id,
                    SchemaPattern::Exact(schema.clone()),
                )
                .expect("pin adapter receive");
            harness
                .pin_thing(
                    &PrincipalId::root(),
                    BusAction::Request,
                    thing_id,
                    SchemaPattern::Exact(schema),
                )
                .expect("pin root request");
        }
    }

    #[tokio::test]
    async fn an_exhausted_hop_budget_is_refused_before_any_work() {
        let dir = tempfile::tempdir().expect("temp dir");
        let harness = TestHarness::new();
        let adapter = Arc::new(
            ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())).expect("adapter builds"),
        );
        harness
            .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        adapter.wait_ready().await.expect("ready");
        let thing_id = harness
            .bus()
            .paths()
            .resolve(&config_path())
            .expect("the config Thing is mounted");
        pin_mutations(&harness, thing_id);

        let before = adapter.revisions().await.expect("revisions").len();

        // hop_count 1 on the way in: the bus decrements it on dispatch, so the Adapter is
        // handed a Request with no budget left.
        let event = Event::request(
            thing_id,
            config_path(),
            home_set_request_schema_name(),
            json!({ "home": { "name": "Example Home" }, "reason": "should not be applied" }),
            300,
            PrincipalId::root(),
            Origin::Human,
        )
        .with_causality(Causality::with_hops(1));
        let _ = harness.bus().request(event).await;

        assert_eq!(
            adapter.revisions().await.expect("revisions").len(),
            before,
            "an unauditable request must not mutate anything"
        );
        assert!(
            !dir.path().join("home.toml").exists(),
            "an unauditable request must not write the live tree"
        );
        assert!(
            harness
                .next_event_matching(
                    CONFIG_ADAPTER_PRINCIPAL,
                    home_set_response_schema_name(),
                    QUIET
                )
                .await
                .is_err(),
            "no Response can be emitted for an exhausted hop budget"
        );
        assert!(
            harness
                .next_fact_matching(
                    CONFIG_ADAPTER_PRINCIPAL,
                    config_changed_schema_name(),
                    QUIET
                )
                .await
                .is_err(),
            "no audit Fact can be emitted for an exhausted hop budget"
        );
    }

    #[tokio::test]
    async fn a_mutation_that_changes_nothing_still_answers_and_emits_one_fact() {
        let dir = tempfile::tempdir().expect("temp dir");
        let harness = TestHarness::new();
        let adapter = Arc::new(
            ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())).expect("adapter builds"),
        );
        harness
            .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        adapter.wait_ready().await.expect("ready");
        let thing_id = harness
            .bus()
            .paths()
            .resolve(&config_path())
            .expect("the config Thing is mounted");
        pin_mutations(&harness, thing_id);

        let payload = json!({ "home": { "name": "Example Home" }, "reason": "renaming" });
        let first = harness
            .request(
                CONFIG_ADAPTER_PRINCIPAL,
                home_set_request_schema_name(),
                payload.clone(),
            )
            .await
            .expect("answered");
        let first: HomeSetResponse =
            serde_json::from_value(first.payload).expect("the response parses");
        assert!(first.ok);
        assert_eq!(first.revision, Some(1));
        assert!(!first.changed_paths.is_empty());

        let fact = harness
            .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
            .await
            .expect("the first mutation emits an audit Fact");
        let changed: ConfigChanged =
            serde_json::from_value(fact.payload.clone()).expect("the payload parses");
        assert_eq!(changed.change, CHANGE_HOME_SET);
        assert_eq!(changed.revision, 1);
        assert_eq!(changed.previous_revision, 0);
        assert_eq!(
            changed.request_id,
            fact.causality.caused_by.map(|id| id.to_string()),
            "a request-derived Fact names the causing Request"
        );
        assert!(changed.request_id.is_some());

        let revisions_before = adapter.revisions().await.expect("revisions").len();

        // The same document again: nothing to write, so no revision is published.
        let second = harness
            .request(
                CONFIG_ADAPTER_PRINCIPAL,
                home_set_request_schema_name(),
                payload,
            )
            .await
            .expect("answered");
        let second: HomeSetResponse =
            serde_json::from_value(second.payload).expect("the response parses");
        assert!(second.ok);
        assert!(!second.dry_run);
        assert_eq!(second.revision, Some(1));
        assert!(second.changed_paths.is_empty());
        assert_eq!(
            adapter.revisions().await.expect("revisions").len(),
            revisions_before,
            "a no-op publishes no revision"
        );

        let noop_fact = harness
            .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
            .await
            .expect("a no-op still emits exactly one audit Fact");
        let noop: ConfigChanged =
            serde_json::from_value(noop_fact.payload.clone()).expect("the payload parses");
        assert_eq!(noop.change, CHANGE_HOME_SET);
        assert_eq!(noop.revision, 1);
        assert_eq!(noop.previous_revision, 1);
        assert!(noop.changed_paths.is_empty());
        assert_eq!(
            noop.request_id,
            noop_fact.causality.caused_by.map(|id| id.to_string())
        );
        assert!(noop.request_id.is_some());
    }

    #[tokio::test]
    async fn mutation_response_waits_for_announced_mark_on_disk() {
        let dir = tempfile::tempdir().expect("temp dir");
        let harness = TestHarness::new();
        let adapter = Arc::new(
            ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())).expect("adapter builds"),
        );
        harness
            .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        adapter.wait_ready().await.expect("ready");
        let thing_id = harness
            .bus()
            .paths()
            .resolve(&config_path())
            .expect("the config Thing is mounted");
        pin_mutations(&harness, thing_id);

        let response = harness
            .request(
                CONFIG_ADAPTER_PRINCIPAL,
                home_set_request_schema_name(),
                json!({ "home": { "name": "Example Home" }, "reason": "initial" }),
            )
            .await
            .expect("answered");
        let parsed: HomeSetResponse =
            serde_json::from_value(response.payload).expect("the response parses");
        assert!(parsed.ok);
        assert_eq!(parsed.revision, Some(1));

        // Immediately on receiving the Response — before any extra wait or follow-up
        // request — the announced mark must already be on disk so callers and
        // snapshots never race with trailing bookkeeping writes.
        assert_eq!(
            std::fs::read_to_string(dir.path().join("history/announced"))
                .expect("history/announced is written before the Response is sent"),
            "1\n"
        );
        assert_eq!(adapter.store.announced_revision().expect("announced"), 1);
    }

    #[tokio::test]
    async fn startup_announces_a_revision_that_was_never_announced() {
        let dir = tempfile::tempdir().expect("temp dir");
        {
            let store = ConfigStore::open(dir.path()).expect("store opens");
            let actor = Actor::new(
                "/users/root",
                "human",
                Some("changed while the adapter was down".to_string()),
            );
            store
                .apply(
                    ConfigChange::SetHome(HomeConfig::new("Example Home")),
                    &actor,
                )
                .expect("home applies");
            assert_eq!(store.head_revision().expect("head"), 1);
            assert_eq!(store.announced_revision().expect("announced"), 0);
        }

        let harness = TestHarness::new();
        let adapter = Arc::new(
            ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())).expect("adapter builds"),
        );
        harness
            .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        adapter.wait_ready().await.expect("ready");

        let fact = harness
            .next_fact_matching(CONFIG_ADAPTER_PRINCIPAL, config_changed_schema_name(), WAIT)
            .await
            .expect("a reconcile Fact is emitted at startup");
        let changed: ConfigChanged =
            serde_json::from_value(fact.payload.clone()).expect("the payload parses");
        assert_eq!(changed.change, CHANGE_RECONCILE);
        assert_eq!(changed.revision, 1);
        assert_eq!(changed.previous_revision, 0);
        assert_eq!(changed.request_id, None);
        assert_eq!(changed.correlation_id, None);
        assert_eq!(changed.target, None);
        assert_eq!(changed.actor_principal, "/users/root");
        assert_eq!(changed.actor_origin, "human");
        assert_eq!(
            changed.reason.as_deref(),
            Some("changed while the adapter was down")
        );
        assert_eq!(changed.changed_paths, vec!["home.toml".to_string()]);
        assert_eq!(
            fact.causality.caused_by, None,
            "a reconcile Fact is a root Fact"
        );
        assert_eq!(fact.emitter, config_principal());
    }

    #[tokio::test]
    async fn a_restarted_adapter_adopts_the_thing_it_owns() {
        let dir = tempfile::tempdir().expect("temp dir");
        let harness = TestHarness::new();
        let adapter = Arc::new(
            ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())).expect("adapter builds"),
        );
        harness
            .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        adapter.wait_ready().await.expect("ready");
        let thing_id = harness
            .bus()
            .paths()
            .resolve(&config_path())
            .expect("the config Thing is mounted");

        assert!(harness.supervisor().stop_adapter(&config_principal()));
        drop(adapter);

        // The first Adapter's store lock is released when its task ends.
        let mut restarted = None;
        for _ in 0..100 {
            match ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())) {
                Ok(adapter) => {
                    restarted = Some(Arc::new(adapter));
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        let restarted = restarted.expect("the root lock is released after a clean stop");

        harness
            .mount_adapter(Arc::clone(&restarted) as Arc<dyn Adapter>)
            .await
            .expect("mount again");
        restarted
            .wait_ready()
            .await
            .expect("the restarted adapter proves ownership of the mounted Thing");
        assert_eq!(
            harness
                .bus()
                .paths()
                .resolve(&config_path())
                .expect("still mounted"),
            thing_id,
            "a restart reuses the Thing it already owns"
        );
    }

    /// An adapter that mounts a Thing at the configuration path on behalf of somebody else.
    struct ForeignAdapter {
        manifest: AdapterManifest,
    }

    #[async_trait]
    impl Adapter for ForeignAdapter {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            ctx: AdapterContext,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            let mut emitted = response_schema_names();
            emitted.push(config_changed_schema_name());
            ctx.register_thing(config_path(), emitted, request_schema_names())?;
            let _ = shutdown.changed().await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_path_mounted_by_another_principal_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let harness = TestHarness::new();

        let foreign_principal =
            PrincipalId::new("/adapters/squatter").expect("valid foreign principal");
        let foreign_config = ConfigAdapterConfig::new(dir.path().join("foreign")).with_prefix(
            foreign_principal.clone(),
            Path::new("/adapters").expect("valid prefix"),
        );
        let foreign = Arc::new(ForeignAdapter {
            manifest: ConfigAdapter::build_manifest(&foreign_config).expect("manifest"),
        });
        harness
            .mount_adapter(foreign as Arc<dyn Adapter>)
            .await
            .expect("mount the squatter");
        let squatted = harness
            .bus()
            .paths()
            .resolve(&config_path())
            .expect("the squatter mounted the configuration path");

        let adapter = Arc::new(
            ConfigAdapter::new(ConfigAdapterConfig::new(dir.path())).expect("adapter builds"),
        );
        harness
            .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
            .await
            .expect("mount");
        let outcome = adapter.wait_ready().await;
        assert!(
            outcome.is_err(),
            "the adapter must not adopt a Thing owned by another principal"
        );
        assert_eq!(
            harness.bus().paths().resolve(&config_path()),
            Some(squatted),
            "the squatter keeps the path"
        );
        assert!(
            adapter.revisions().await.is_ok(),
            "the adapter is still usable for read-only inspection"
        );
    }
}
