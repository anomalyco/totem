//! `wrath-adapter-recorder`: Removable rolling-retention storage sink Adapter for Wrath.
//!
//! Strictly implements `wrath_adapter_sdk::wrath_core::Adapter` against the public `AdapterContext`
//! API only (zero private core hooks).
//!
//! Security & architectural split (adapters stack, Invariant 11, M4):
//! - [`RecorderAdapter`] declares `SubscriberClass::Storage` so `wrath-core`
//!   automatically blocks all `ephemeral` schemas even on `/**` AND forces its
//!   capture route to `RouteRole::Observer` so it never masks `NoRoute`.
//! - [`RecorderQueryAdapter`] shares the same [`RecorderStore`] with zero
//!   `Receive /**` grants; it handles `recorder.query.request@1` on the
//!   recorder's control path as `RouteRole::Handler`, enforces fail-closed
//!   principal authorization & scope filtering, rejects malformed payloads,
//!   and ORs returned events' provenance taint into `recorder.query.response@1`.
//! - The same handler answers `recorder.stats.query.request@1` from the
//!   long-term statistics rollups with identical authorization, scope and
//!   provenance-taint enforcement.
//! - Removing [`RecorderAdapter`] cleanly tears down both capture and query
//!   without affecting core or active Flows: the core stores nothing.
//!
//! # Query responses are ephemeral (H4)
//!
//! Both `recorder.query.response@1` and `recorder.stats.query.response@1` are registered
//! with [`Schema::with_ephemeral`] enabled. `wrath-core` Invariant 11 then unconditionally
//! blocks `SubscriberClass::Storage` and `SubscriberClass::Agent` subscribers — even ones
//! holding a `Receive /**` grant — from receiving a query response, so a persistence sink
//! can never archive a history dump and an agent can never observe another principal's
//! query results.
//!
//! `Receive` on `owned_prefix` for either query response schema must only ever be granted
//! to the authorized query principals themselves (root and the principals named in
//! [`RecorderConfig::query_policies`]); the recorder's own manifests deliberately hold no
//! such grant.

pub mod store;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::json;
use tokio::sync::watch;
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, Delivery, DeliveryClass,
    EgressRule, Event, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, Provenance, RouteFilter, SafetyClass, SandboxCapability, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Subscription, Supervisor,
};

pub use store::{
    QueryOrder, QueryScope, RecorderQueryRequest, RecorderQueryResponse, RecorderStatsQueryRequest,
    RecorderStatsQueryResponse, RecorderStorage, RecorderStore, RetentionPolicy, StatBucket,
    StatsQueryResult, StatsResolution, DAILY_BUCKET_SECONDS, DEFAULT_QUERY_LIMIT,
    HOURLY_BUCKET_SECONDS, MAX_METRICS_PER_EVENT, MAX_METRIC_KEY_LEN, MAX_METRIC_MAGNITUDE,
    MAX_QUERY_LIMIT, MAX_SCAN_ROWS, MAX_SERIES_PER_THING, MAX_TOTAL_SERIES,
    SHORT_TERM_BUCKET_SECONDS,
};

/// Canonical schema names owned by the Recorder adapters.
pub const RECORDER_QUERY_REQUEST_SCHEMA: &str = "recorder.query.request@1";
pub const RECORDER_QUERY_RESPONSE_SCHEMA: &str = "recorder.query.response@1";
pub const RECORDER_STATS_QUERY_REQUEST_SCHEMA: &str = "recorder.stats.query.request@1";
pub const RECORDER_STATS_QUERY_RESPONSE_SCHEMA: &str = "recorder.stats.query.response@1";

pub fn recorder_query_request_schema_name() -> SchemaName {
    SchemaName::parse(RECORDER_QUERY_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn recorder_query_response_schema_name() -> SchemaName {
    SchemaName::parse(RECORDER_QUERY_RESPONSE_SCHEMA).expect("static schema valid")
}

pub fn recorder_stats_query_request_schema_name() -> SchemaName {
    SchemaName::parse(RECORDER_STATS_QUERY_REQUEST_SCHEMA).expect("static schema valid")
}

pub fn recorder_stats_query_response_schema_name() -> SchemaName {
    SchemaName::parse(RECORDER_STATS_QUERY_RESPONSE_SCHEMA).expect("static schema valid")
}

/// Returns the [`Schema`] descriptors registered for recorder queries.
pub fn recorder_schemas() -> Vec<Schema> {
    vec![
        Schema::new(
            recorder_query_request_schema_name(),
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "thing_id": { "type": "object" },
                    "path": { "type": "string" },
                    "path_glob": { "type": "string" },
                    "schema": { "type": "string" },
                    "schema_pattern": { "type": "object" },
                    "from": { "type": "string", "format": "date-time" },
                    "to": { "type": "string", "format": "date-time" },
                    "order": { "type": "string", "enum": ["asc", "desc"] },
                    "limit": { "type": "integer", "minimum": 0 }
                }
            }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description("Query historical events persisted by the Recorder Adapter"),
        Schema::new(
            recorder_query_response_schema_name(),
            json!({
                "type": "object",
                "required": ["ok", "events", "total_matched", "truncated"]
            }),
        )
        .with_safety(SafetyClass::Standard)
        // H4: live-only. `wrath-core` Invariant 11 blocks Storage & Agent subscribers from
        // ever receiving (or persisting) a history dump, even with a `Receive /**` grant.
        .with_ephemeral(true)
        .with_description("Ordered historical events matching a recorder.query.request@1"),
        Schema::new(
            recorder_stats_query_request_schema_name(),
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "resolution": {
                        "type": "string",
                        "enum": ["short_term", "hourly", "daily"]
                    },
                    "thing_id": { "type": "object" },
                    "path": { "type": "string" },
                    "path_glob": { "type": "string" },
                    "schema": { "type": "string" },
                    "schema_pattern": { "type": "object" },
                    "metric_key": { "type": "string" },
                    "from": { "type": "string", "format": "date-time" },
                    "to": { "type": "string", "format": "date-time" },
                    "order": { "type": "string", "enum": ["asc", "desc"] },
                    "limit": { "type": "integer", "minimum": 0 }
                }
            }),
        )
        .with_safety(SafetyClass::Standard)
        .with_description(
            "Query long-term statistics rollups (5-minute, hourly, daily) persisted by the Recorder Adapter",
        ),
        Schema::new(
            recorder_stats_query_response_schema_name(),
            json!({
                "type": "object",
                "required": ["ok", "resolution", "buckets", "total_matched", "truncated"]
            }),
        )
        .with_safety(SafetyClass::Standard)
        // H4: live-only, exactly like `recorder.query.response@1`.
        .with_ephemeral(true)
        .with_description("Aggregated statistics buckets matching a recorder.stats.query.request@1"),
    ]
}

/// Authorization policy permitting a principal to query persisted history within `scope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecorderQueryPolicy {
    pub principal: PrincipalId,
    pub scope: QueryScope,
}

impl RecorderQueryPolicy {
    /// Permits `principal` to query all persisted non-ephemeral history.
    pub fn allow_all(principal: PrincipalId) -> Self {
        Self {
            principal,
            scope: QueryScope::unrestricted(),
        }
    }

    /// Permits `principal` to query only events matching `allowed_targets` and `allowed_schemas`.
    ///
    /// The resulting scope is **fail-closed**: an empty `allowed_targets` or an empty
    /// `allowed_schemas` list matches nothing at all, so
    /// `RecorderQueryPolicy::scoped(p, vec![], vec![])` can never fall back to full history
    /// access (M5). Use [`RecorderQueryPolicy::allow_all`] for an unrestricted principal.
    pub fn scoped(
        principal: PrincipalId,
        allowed_targets: Vec<GrantTarget>,
        allowed_schemas: Vec<SchemaPattern>,
    ) -> Self {
        Self {
            principal,
            scope: QueryScope::restricted(allowed_targets, allowed_schemas),
        }
    }
}

/// The host's answer to "does it trust this principal like its owner", asked at each query.
#[derive(Clone)]
pub struct OwnerCheck(Arc<dyn Fn(&PrincipalId) -> bool + Send + Sync>);

impl OwnerCheck {
    /// Answers with `check`.
    pub fn new(check: impl Fn(&PrincipalId) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(check))
    }

    /// Answers no for everyone.
    pub fn nobody() -> Self {
        Self::new(|_| false)
    }
}

impl std::fmt::Debug for OwnerCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnerCheck")
    }
}

/// Configuration for [`RecorderAdapter`] and its companion [`RecorderQueryAdapter`].
#[derive(Debug, Clone)]
pub struct RecorderConfig {
    /// Principal for the `SubscriberClass::Storage` capture sink.
    pub principal: PrincipalId,
    /// Principal for the least-privilege `SubscriberClass::Standard` query handler.
    pub query_principal: PrincipalId,
    /// Owned control prefix where `recorder.query.request@1` is mounted.
    pub owned_prefix: Path,
    pub storage: RecorderStorage,
    pub retention: RetentionPolicy,
    pub capture_target: GrantTarget,
    pub capture_schema: SchemaPattern,
    pub delivery: DeliveryClass,
    /// When `true` (default), events under `owned_prefix` (such as recorder queries
    /// and responses) are not recorded into history.
    pub exclude_self: bool,
    /// Principals (in addition to `PrincipalId::root()`) authorized to query recorded history.
    pub query_policies: Vec<RecorderQueryPolicy>,
    /// People the host trusts like its owner: they read all history, as `PrincipalId::root()`
    /// does. Asked at each query, so trust given while the hub runs applies at once.
    pub owners: OwnerCheck,
    /// How long a clean stop may spend writing what is still queued. Whatever is left when it
    /// runs out is counted in the [`RecorderStopReport`], never dropped silently.
    pub stop_budget: Duration,
}

/// How long a clean stop may spend writing queued activity by default.
pub const DEFAULT_STOP_BUDGET: Duration = Duration::from_secs(10);

/// What the recorder wrote while it stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecorderStopReport {
    /// Queued events written to storage after the stop was asked for.
    pub written: u64,
    /// Queued events that could not be written before [`RecorderConfig::stop_budget`] ran out.
    pub left_behind: u64,
    /// `true` when the stop budget ran out before the queue was empty.
    pub out_of_time: bool,
}

/// Waits for the recorder to finish stopping and reports what it wrote.
///
/// Take it with [`RecorderHandle::stop_watch`] before stopping the hub: the hub process must
/// not exit until the recorder has written what was queued.
#[derive(Clone)]
pub struct RecorderStopWatch {
    rx: watch::Receiver<Option<RecorderStopReport>>,
}

impl RecorderStopWatch {
    /// Waits up to `limit` for the recorder to stop. `None` means it did not finish in time
    /// (or never ran).
    pub async fn wait(mut self, limit: Duration) -> Option<RecorderStopReport> {
        let finished = tokio::time::timeout(limit, self.rx.wait_for(Option::is_some)).await;
        match finished {
            Ok(Ok(report)) => *report,
            _ => None,
        }
    }
}

impl Default for RecorderConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl RecorderConfig {
    /// Creates a fail-closed, rolling-retention in-memory recorder configuration at `/adapters/recorder`.
    pub fn new() -> Self {
        Self {
            principal: PrincipalId::new("/adapters/recorder")
                .expect("static recorder principal valid"),
            query_principal: PrincipalId::new("/adapters/recorder-query")
                .expect("static recorder query principal valid"),
            owned_prefix: Path::new("/adapters/recorder").expect("static recorder prefix valid"),
            storage: RecorderStorage::InMemory,
            retention: RetentionPolicy::default(),
            capture_target: GrantTarget::PathGlob(PathGlob::any()),
            capture_schema: SchemaPattern::Any,
            delivery: DeliveryClass::Reliable { capacity: 4_096 },
            exclude_self: true,
            query_policies: Vec::new(),
            owners: OwnerCheck::nobody(),
            stop_budget: DEFAULT_STOP_BUDGET,
        }
    }

    /// Lets whoever `owners` answers for read all history (see [`RecorderConfig::owners`]).
    pub fn with_owners(mut self, owners: OwnerCheck) -> Self {
        self.owners = owners;
        self
    }

    /// Sets how long a clean stop may spend writing what is still queued.
    pub fn with_stop_budget(mut self, budget: Duration) -> Self {
        self.stop_budget = budget;
        self
    }

    pub fn with_prefix(mut self, principal: PrincipalId, owned_prefix: Path) -> Self {
        self.principal = principal;
        self.owned_prefix = owned_prefix;
        self
    }

    pub fn with_query_principal(mut self, query_principal: PrincipalId) -> Self {
        self.query_principal = query_principal;
        self
    }

    pub fn with_storage(mut self, storage: RecorderStorage) -> Self {
        self.storage = storage;
        self
    }

    pub fn with_retention(mut self, retention: RetentionPolicy) -> Self {
        self.retention = retention;
        self
    }

    pub fn with_capture_filter(mut self, target: GrantTarget, schema: SchemaPattern) -> Self {
        self.capture_target = target;
        self.capture_schema = schema;
        self
    }

    // A schema-specific subscription opts in explicitly. Keep clock ticks for
    // time-triggered replay and all command outcomes, including rejections.
    fn should_record(&self, event: &Event) -> bool {
        if self.exclude_self && event.path.is_under(&self.owned_prefix) {
            return false;
        }
        !matches!(self.capture_schema, SchemaPattern::Any)
            || !matches!(
                event.schema.as_str(),
                "discovery.found@1"
                    | "discovery.lost@1"
                    | "flow.list.request@1"
                    | "flow.list.response@1"
                    | "scene.list.request@1"
                    | "scene.list.response@1"
                    | "adapter.health@1"
            )
    }

    pub fn with_exclude_self(mut self, exclude_self: bool) -> Self {
        self.exclude_self = exclude_self;
        self
    }

    /// Authorizes `principal` to query recorded history without scope restriction.
    pub fn with_query_principal_allowed(mut self, principal: PrincipalId) -> Self {
        self.query_policies
            .push(RecorderQueryPolicy::allow_all(principal));
        self
    }

    /// Adds a scoped [`RecorderQueryPolicy`] for a querying principal.
    pub fn with_query_policy(mut self, policy: RecorderQueryPolicy) -> Self {
        self.query_policies.push(policy);
        self
    }
}

/// Atomic observability counters shared by [`RecorderAdapter`] and [`RecorderQueryAdapter`].
#[derive(Debug, Default)]
pub struct RecorderStats {
    events_recorded: AtomicU64,
    events_purged: AtomicU64,
    queries_served: AtomicU64,
    queries_rejected: AtomicU64,
}

/// Snapshot of [`RecorderStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecorderStatsSnapshot {
    pub events_recorded: u64,
    pub events_purged: u64,
    pub queries_served: u64,
    pub queries_rejected: u64,
}

impl RecorderStats {
    pub fn snapshot(&self) -> RecorderStatsSnapshot {
        RecorderStatsSnapshot {
            events_recorded: self.events_recorded.load(Ordering::Relaxed),
            events_purged: self.events_purged.load(Ordering::Relaxed),
            queries_served: self.queries_served.load(Ordering::Relaxed),
            queries_rejected: self.queries_rejected.load(Ordering::Relaxed),
        }
    }
}

/// Removable rolling-retention storage sink Adapter (`SubscriberClass::Storage`).
pub struct RecorderAdapter {
    manifest: AdapterManifest,
    config: RecorderConfig,
    store: Arc<RecorderStore>,
    stats: Arc<RecorderStats>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
    linked_stop_tx: watch::Sender<bool>,
    linked_stop_rx: watch::Receiver<bool>,
    stopped_tx: watch::Sender<Option<RecorderStopReport>>,
}

impl RecorderAdapter {
    /// Creates a new [`RecorderAdapter`] and initializes its SQLite store.
    pub fn new(config: RecorderConfig) -> Result<Self, CoreError> {
        let store = Arc::new(RecorderStore::open(&config.storage)?);
        let manifest = Self::build_manifest(&config)?;
        let (ready_tx, ready_rx) = watch::channel(false);
        let (linked_stop_tx, linked_stop_rx) = watch::channel(false);
        let (stopped_tx, _) = watch::channel(None);
        Ok(Self {
            manifest,
            config,
            store,
            stats: Arc::new(RecorderStats::default()),
            ready_tx,
            ready_rx,
            linked_stop_tx,
            linked_stop_rx,
            stopped_tx,
        })
    }

    /// A watch that resolves once this recorder has stopped and written what was queued.
    pub fn stop_watch(&self) -> RecorderStopWatch {
        RecorderStopWatch {
            rx: self.stopped_tx.subscribe(),
        }
    }

    /// Creates the paired least-privilege [`RecorderQueryAdapter`] sharing this recorder's
    /// SQLite store, stats, and linked shutdown signal.
    pub fn query_adapter(&self) -> Result<RecorderQueryAdapter, CoreError> {
        RecorderQueryAdapter::from_shared(
            self.config.clone(),
            Arc::clone(&self.store),
            Arc::clone(&self.stats),
            self.linked_stop_rx.clone(),
        )
    }

    /// Builds the declarative [`AdapterManifest`] with `SubscriberClass::Storage`.
    pub fn build_manifest(config: &RecorderConfig) -> Result<AdapterManifest, CoreError> {
        let own_glob = if config.owned_prefix.as_str() == "/" {
            PathGlob::any()
        } else {
            PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))?
        };
        let health = SchemaName::adapter_health();

        Ok(AdapterManifest {
            name: "wrath-adapter-recorder".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            // Critical invariant (Invariant 11 & M4): core NEVER delivers ephemeral schemas
            // to Storage AND forces Storage routes to RouteRole::Observer.
            subscriber_class: SubscriberClass::Storage,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted: vec![health.clone()],
            schemas_accepted: Vec::new(),
            bus_grants: vec![
                Grant::new(
                    config.principal.clone(),
                    BusAction::Receive,
                    config.capture_target.clone(),
                    config.capture_schema.clone(),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    config.principal.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(own_glob),
                    SchemaPattern::Exact(health),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        })
    }

    /// Waits until the capture sink subscription is attached.
    pub async fn wait_ready(&self) -> Result<(), CoreError> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(CoreError::Adapter(
                    "recorder adapter shut down before becoming ready".to_string(),
                ));
            }
        }
    }

    /// Returns a snapshot of observability counters.
    pub fn stats(&self) -> RecorderStatsSnapshot {
        self.stats.snapshot()
    }

    /// Returns the number of events currently retained in storage.
    pub fn recorded_count(&self) -> Result<usize, CoreError> {
        self.store.count()
    }

    /// Returns how many metric samples were dropped by the rollup series caps
    /// ([`MAX_SERIES_PER_THING`] / [`MAX_TOTAL_SERIES`]).
    pub fn series_dropped(&self) -> u64 {
        self.store.series_dropped()
    }

    /// Triggers an immediate retention sweep evaluated at `now` against `recorded_at_ns`.
    pub fn purge_at(&self, now: DateTime<Utc>) -> Result<usize, CoreError> {
        let deleted = self.store.purge(&self.config.retention, now)?;
        if deleted > 0 {
            self.stats
                .events_purged
                .fetch_add(deleted as u64, Ordering::Relaxed);
        }
        Ok(deleted)
    }

    /// Exposes the underlying [`RecorderStore`] handle.
    pub fn store(&self) -> &Arc<RecorderStore> {
        &self.store
    }
}

#[async_trait]
impl Adapter for RecorderAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let capture_sub = ctx.subscribe_observer(
            RouteFilter::new(
                self.config.capture_target.clone(),
                self.config.capture_schema.clone(),
            )
            .with_retained(false),
            self.config.delivery,
        );

        let mut sweep_ticker = tokio::time::interval(self.config.retention.purge_interval());
        sweep_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate first tick.
        sweep_ticker.tick().await;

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
                _ = sweep_ticker.tick() => {
                    let store = Arc::clone(&self.store);
                    let policy = self.config.retention.clone();
                    let sweep_res = tokio::task::spawn_blocking(move || {
                        store.purge(&policy, Utc::now())
                    })
                    .await;
                    match sweep_res {
                        Ok(Ok(deleted)) if deleted > 0 => {
                            self.stats.events_purged.fetch_add(deleted as u64, Ordering::Relaxed);
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(err)) => {
                            tracing::warn!(error = %err, "recorder periodic retention sweep failed");
                        }
                        Err(join_err) => {
                            tracing::warn!(error = %join_err, "recorder purge blocking task panicked");
                        }
                    }
                }
                maybe_capture = capture_sub.recv() => {
                    let Some(delivery) = maybe_capture else {
                        break;
                    };
                    let ev = delivery.event;
                    if self.config.should_record(&ev) {
                        let store = Arc::clone(&self.store);
                        let policy = self.config.retention.clone();
                        let ev_id = ev.id;
                        let rec_res = tokio::task::spawn_blocking(move || {
                            store.record(&ev, &policy, Utc::now())
                        })
                        .await;
                        match rec_res {
                            Ok(Ok(purged)) => {
                                self.stats.events_recorded.fetch_add(1, Ordering::Relaxed);
                                if purged > 0 {
                                    self.stats.events_purged.fetch_add(purged as u64, Ordering::Relaxed);
                                }
                            }
                            Ok(Err(err)) => {
                                tracing::warn!(
                                    event_id = %ev_id,
                                    error = %err,
                                    "failed to record event"
                                );
                            }
                            Err(join_err) => {
                                tracing::warn!(
                                    event_id = %ev_id,
                                    error = %join_err,
                                    "recorder write blocking task panicked"
                                );
                            }
                        }
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }

        // A clean stop writes what is still queued before the recorder lets go of it, within
        // the stop budget; anything left is counted and logged, never dropped silently.
        let report = self.drain_on_stop(&capture_sub).await;
        if report.out_of_time {
            tracing::warn!(
                written = report.written,
                left_behind = report.left_behind,
                budget_ms = self.config.stop_budget.as_millis() as u64,
                "activity history: the stop time limit ran out with events still queued; \
                 those events were not saved"
            );
        } else if report.written > 0 {
            tracing::info!(written = report.written, "activity history: saved queued events before stopping");
        }
        let _ = self.ready_tx.send(false);
        let _ = self.linked_stop_tx.send(true);
        self.stopped_tx.send_replace(Some(report));
        Ok(())
    }
}

impl RecorderAdapter {
    /// Writes every delivery still queued on `capture_sub`, acknowledging each once written,
    /// until the queue is empty or [`RecorderConfig::stop_budget`] runs out.
    async fn drain_on_stop(&self, capture_sub: &Subscription) -> RecorderStopReport {
        const BATCH: usize = 256;
        let deadline = std::time::Instant::now() + self.config.stop_budget;
        let mut report = RecorderStopReport::default();
        loop {
            let mut batch = Vec::with_capacity(BATCH);
            while batch.len() < BATCH {
                match capture_sub.try_recv() {
                    Some(delivery) => batch.push(delivery),
                    None => break,
                }
            }
            if batch.is_empty() {
                return report;
            }
            if std::time::Instant::now() >= deadline {
                report.out_of_time = true;
                report.left_behind += batch.len() as u64;
                while capture_sub.try_recv().is_some() {
                    report.left_behind += 1;
                }
                return report;
            }
            let batch_len = batch.len() as u64;
            let store = Arc::clone(&self.store);
            let config = self.config.clone();
            let written = tokio::task::spawn_blocking(move || {
                let mut outcomes = Vec::with_capacity(batch.len());
                for delivery in batch {
                    let ev = &delivery.event;
                    let outcome = if config.should_record(ev) {
                        store.record(ev, &config.retention, Utc::now()).map(Some)
                    } else {
                        Ok(None)
                    };
                    outcomes.push((delivery, outcome));
                }
                outcomes
            })
            .await;
            let outcomes = match written {
                Ok(outcomes) => outcomes,
                Err(join_err) => {
                    tracing::warn!(error = %join_err, "recorder write blocking task panicked while stopping");
                    report.left_behind += batch_len;
                    continue;
                }
            };
            for (delivery, outcome) in outcomes {
                match outcome {
                    Ok(Some(purged)) => {
                        report.written += 1;
                        self.stats.events_recorded.fetch_add(1, Ordering::Relaxed);
                        if purged > 0 {
                            self.stats
                                .events_purged
                                .fetch_add(purged as u64, Ordering::Relaxed);
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        report.left_behind += 1;
                        tracing::warn!(event_id = %delivery.event.id, error = %err, "failed to record event while stopping");
                    }
                }
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }
    }
}

/// Companion least-privilege Request Handler Adapter answering `recorder.query.request@1`.
///
/// Holds ZERO `Receive /**` grants; only handles `recorder.query.request@1` on `owned_prefix`.
pub struct RecorderQueryAdapter {
    manifest: AdapterManifest,
    config: RecorderConfig,
    store: Arc<RecorderStore>,
    stats: Arc<RecorderStats>,
    linked_stop_rx: watch::Receiver<bool>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl RecorderQueryAdapter {
    fn from_shared(
        config: RecorderConfig,
        store: Arc<RecorderStore>,
        stats: Arc<RecorderStats>,
        linked_stop_rx: watch::Receiver<bool>,
    ) -> Result<Self, CoreError> {
        let manifest = Self::build_manifest(&config)?;
        let (ready_tx, ready_rx) = watch::channel(false);
        Ok(Self {
            manifest,
            config,
            store,
            stats,
            linked_stop_rx,
            ready_tx,
            ready_rx,
        })
    }

    /// Builds the least-privilege [`AdapterManifest`] for the query handler (zero `Receive /**`).
    pub fn build_manifest(config: &RecorderConfig) -> Result<AdapterManifest, CoreError> {
        let own_glob = if config.owned_prefix.as_str() == "/" {
            PathGlob::any()
        } else {
            PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))?
        };
        let bus_path = Path::new("/system/bus").expect("static bus path valid");
        let query_req = recorder_query_request_schema_name();
        let query_resp = recorder_query_response_schema_name();
        let stats_req = recorder_stats_query_request_schema_name();
        let stats_resp = recorder_stats_query_response_schema_name();
        let health = SchemaName::adapter_health();

        let mut bus_grants = Vec::new();
        for schema in [&query_req, &query_resp, &stats_req, &stats_resp] {
            bus_grants.push(Grant::new(
                config.query_principal.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(bus_path.clone()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        for schema in [&query_req, &stats_req] {
            bus_grants.push(Grant::new(
                config.query_principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        for schema in [&query_resp, &stats_resp, &health] {
            bus_grants.push(Grant::new(
                config.query_principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(own_glob.clone()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }

        Ok(AdapterManifest {
            name: "wrath-adapter-recorder-query".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.query_principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted: vec![query_resp, stats_resp, health],
            schemas_accepted: vec![query_req, stats_req],
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        })
    }

    /// Waits until the query Thing and handler route are registered.
    pub async fn wait_ready(&self) -> Result<(), CoreError> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(CoreError::Adapter(
                    "recorder query adapter shut down before becoming ready".to_string(),
                ));
            }
        }
    }

    fn authorize_query(&self, requester: &PrincipalId) -> Result<QueryScope, String> {
        if requester.is_root() || (self.config.owners.0)(requester) {
            return Ok(QueryScope::unrestricted());
        }
        if let Some(policy) = self
            .config
            .query_policies
            .iter()
            .find(|p| &p.principal == requester)
        {
            return Ok(policy.scope.clone());
        }
        Err("unauthorized: this access is not permitted to read activity history".to_string())
    }
}

#[async_trait]
impl Adapter for RecorderQueryAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        for schema in recorder_schemas() {
            ctx.register_schema(schema)?;
        }

        let query_req_schema = recorder_query_request_schema_name();
        let query_resp_schema = recorder_query_response_schema_name();
        let stats_req_schema = recorder_stats_query_request_schema_name();
        let stats_resp_schema = recorder_stats_query_response_schema_name();

        ctx.register_thing(
            self.config.owned_prefix.clone(),
            vec![query_resp_schema.clone(), stats_resp_schema],
            vec![query_req_schema.clone(), stats_req_schema.clone()],
        )?;

        let query_sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(self.config.owned_prefix.clone()),
                SchemaPattern::Exact(query_req_schema),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 128 },
        );

        let stats_sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(self.config.owned_prefix.clone()),
                SchemaPattern::Exact(stats_req_schema),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 128 },
        );

        let mut linked_stop = self.linked_stop_rx.clone();
        let _ = self.ready_tx.send(true);

        loop {
            if *shutdown.borrow() || *linked_stop.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                linked = linked_stop.changed() => {
                    if linked.is_err() || *linked_stop.borrow() {
                        break;
                    }
                }
                maybe_query = query_sub.recv() => {
                    let Some(delivery) = maybe_query else {
                        break;
                    };
                    let req_ev = delivery.event;

                    // 1. Fail-closed authorization check on requester principal.
                    let (response_struct, extra_taint_events) = match self.authorize_query(&req_ev.emitter) {
                        Err(msg) => {
                            self.stats.queries_rejected.fetch_add(1, Ordering::Relaxed);
                            (RecorderQueryResponse::error(msg), Vec::new())
                        }
                        Ok(scope) => {
                            // 2. Strict deserialization: NEVER fall back to unfiltered defaults!
                            match serde_json::from_value::<RecorderQueryRequest>(req_ev.payload.clone()) {
                                Err(err) => {
                                    self.stats.queries_rejected.fetch_add(1, Ordering::Relaxed);
                                    (
                                        RecorderQueryResponse::error(format!(
                                            "invalid recorder.query.request@1 payload: {err}"
                                        )),
                                        Vec::new(),
                                    )
                                }
                                Ok(query) => {
                                    let store = Arc::clone(&self.store);
                                    let q_res = tokio::task::spawn_blocking(move || {
                                        store.query_scoped(&query, &scope)
                                    })
                                    .await;
                                    match q_res {
                                        Ok(Ok(resp)) => {
                                            self.stats.queries_served.fetch_add(1, Ordering::Relaxed);
                                            let provs: Vec<_> = resp
                                                .events
                                                .iter()
                                                .map(|e| e.provenance)
                                                .collect();
                                            (resp, provs)
                                        }
                                        Ok(Err(err)) => {
                                            self.stats.queries_rejected.fetch_add(1, Ordering::Relaxed);
                                            (
                                                RecorderQueryResponse::error(format!(
                                                    "recorder query failed: {err}"
                                                )),
                                                Vec::new(),
                                            )
                                        }
                                        Err(join_err) => {
                                            self.stats.queries_rejected.fetch_add(1, Ordering::Relaxed);
                                            (
                                                RecorderQueryResponse::error(format!(
                                                    "recorder query task failed: {join_err}"
                                                )),
                                                Vec::new(),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    };

                    let mut resp_ev = Event::response_to(
                        &req_ev,
                        query_resp_schema.clone(),
                        serde_json::to_value(&response_struct).unwrap_or_default(),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    // OR the provenance taint of every returned event into the response event
                    // so tainted historical data can NEVER be laundered through a query!
                    for prov in &extra_taint_events {
                        resp_ev.provenance = resp_ev.provenance.merge_parent(prov);
                    }
                    let _ = ctx.emit(resp_ev);

                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
                maybe_stats = stats_sub.recv() => {
                    let Some(delivery) = maybe_stats else {
                        break;
                    };
                    self.serve_stats_query(&ctx, delivery).await;
                }
            }
        }

        let _ = self.ready_tx.send(false);
        Ok(())
    }
}

impl RecorderQueryAdapter {
    /// Answers a single `recorder.stats.query.request@1` with the identical fail-closed
    /// authorization, strict deserialization and scope filtering used for raw history.
    async fn serve_stats_query(&self, ctx: &AdapterContext, delivery: Delivery) {
        let req_ev = delivery.event;

        let (response_struct, extra_taint) = match self.authorize_query(&req_ev.emitter) {
            Err(msg) => {
                self.stats.queries_rejected.fetch_add(1, Ordering::Relaxed);
                (
                    RecorderStatsQueryResponse::error(StatsResolution::default(), msg),
                    None,
                )
            }
            Ok(scope) => {
                // Strict deserialization: NEVER fall back to an unfiltered statistics dump.
                match serde_json::from_value::<RecorderStatsQueryRequest>(req_ev.payload.clone()) {
                    Err(err) => {
                        self.stats.queries_rejected.fetch_add(1, Ordering::Relaxed);
                        (
                            RecorderStatsQueryResponse::error(
                                StatsResolution::default(),
                                format!("invalid recorder.stats.query.request@1 payload: {err}"),
                            ),
                            None,
                        )
                    }
                    Ok(query) => {
                        let store = Arc::clone(&self.store);
                        let q_res = tokio::task::spawn_blocking(move || {
                            store.query_stats_scoped(&query, &scope)
                        })
                        .await;
                        match q_res {
                            Ok(Ok(outcome)) => {
                                self.stats.queries_served.fetch_add(1, Ordering::Relaxed);
                                let taint = (outcome.tainted_by_external || outcome.llm_derived)
                                    .then_some(Provenance {
                                        origin: Origin::Adapter,
                                        tainted_by_external: outcome.tainted_by_external,
                                        llm_derived: outcome.llm_derived,
                                    });
                                (
                                    RecorderStatsQueryResponse {
                                        ok: true,
                                        resolution: outcome.resolution,
                                        buckets: outcome.buckets,
                                        total_matched: outcome.total_matched,
                                        truncated: outcome.truncated,
                                        error: None,
                                    },
                                    taint,
                                )
                            }
                            Ok(Err(err)) => {
                                self.stats.queries_rejected.fetch_add(1, Ordering::Relaxed);
                                (
                                    RecorderStatsQueryResponse::error(
                                        StatsResolution::default(),
                                        format!("recorder statistics query failed: {err}"),
                                    ),
                                    None,
                                )
                            }
                            Err(join_err) => {
                                self.stats.queries_rejected.fetch_add(1, Ordering::Relaxed);
                                (
                                    RecorderStatsQueryResponse::error(
                                        StatsResolution::default(),
                                        format!(
                                            "recorder statistics query task failed: {join_err}"
                                        ),
                                    ),
                                    None,
                                )
                            }
                        }
                    }
                }
            }
        };

        let mut resp_ev = Event::response_to(
            &req_ev,
            recorder_stats_query_response_schema_name(),
            serde_json::to_value(&response_struct).unwrap_or_default(),
            ctx.principal().clone(),
            Origin::Adapter,
        );
        // OR every matched bucket's provenance taint into the response Event so rollup
        // data can NEVER be laundered through a statistics query.
        if let Some(provenance) = extra_taint {
            resp_ev.provenance = resp_ev.provenance.merge_parent(&provenance);
        }
        let _ = ctx.emit(resp_ev);

        if let Some(ack) = delivery.ack {
            ack.ack();
        }
    }
}

/// Handle managing both [`RecorderAdapter`] (Storage sink) and [`RecorderQueryAdapter`] (Handler).
pub struct RecorderHandle {
    recorder: Arc<RecorderAdapter>,
    query: Arc<RecorderQueryAdapter>,
}

/// In-process authority to read only numeric rollups. The host gives this to
/// its HTTP server, never to the bearer or to a bus subscriber.
#[derive(Clone)]
pub struct StatisticsGrant(Arc<RecorderStore>);

impl StatisticsGrant {
    /// Query one mounted identity at one path within an explicit schema allowlist.
    pub async fn query(
        &self,
        request: RecorderStatsQueryRequest,
        schemas: Vec<SchemaName>,
    ) -> Result<StatsQueryResult, CoreError> {
        let (Some(id), Some(_), Some(_), Some(_)) =
            (request.thing_id, &request.path, request.from, request.to)
        else {
            return Err(CoreError::Denied("Statistics need a device and a time window".into()));
        };
        let scope = QueryScope::restricted(
            vec![GrantTarget::Thing(id)],
            schemas.into_iter().map(SchemaPattern::Exact).collect(),
        );
        let store = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || store.query_stats_scoped(&request, &scope))
            .await
            .map_err(|err| CoreError::Adapter(err.to_string()))?
    }
}

impl RecorderHandle {
    /// Grant access to rollups without granting any raw query or event access.
    pub fn grant_statistics(&self) -> StatisticsGrant {
        StatisticsGrant(Arc::clone(self.recorder.store()))
    }

    pub fn recorder(&self) -> &Arc<RecorderAdapter> {
        &self.recorder
    }

    pub fn query_adapter(&self) -> &Arc<RecorderQueryAdapter> {
        &self.query
    }

    pub fn recorder_principal(&self) -> &PrincipalId {
        &self.recorder.manifest().principal
    }

    pub fn query_principal(&self) -> &PrincipalId {
        &self.query.manifest().principal
    }

    pub async fn wait_ready(&self) -> Result<(), CoreError> {
        self.recorder.wait_ready().await?;
        self.query.wait_ready().await?;
        Ok(())
    }

    pub fn stats(&self) -> RecorderStatsSnapshot {
        self.recorder.stats()
    }

    pub fn recorded_count(&self) -> Result<usize, CoreError> {
        self.recorder.recorded_count()
    }

    /// Returns how many metric samples were dropped by the rollup series caps.
    pub fn series_dropped(&self) -> u64 {
        self.recorder.series_dropped()
    }

    pub fn purge_at(&self, now: DateTime<Utc>) -> Result<usize, CoreError> {
        self.recorder.purge_at(now)
    }

    /// A watch that resolves once the recorder has stopped and written what was queued.
    pub fn stop_watch(&self) -> RecorderStopWatch {
        self.recorder.stop_watch()
    }

    /// Stops both the capture sink and query handler under `supervisor`.
    pub fn stop(&self, supervisor: &Supervisor) -> bool {
        let a = supervisor.stop_adapter(self.recorder_principal());
        let b = supervisor.stop_adapter(self.query_principal());
        a || b
    }
}

/// Convenience helper starting both [`RecorderAdapter`] (`SubscriberClass::Storage`) and
/// [`RecorderQueryAdapter`] (`SubscriberClass::Standard`) under `supervisor`.
pub fn start_recorder(
    supervisor: &Arc<Supervisor>,
    config: RecorderConfig,
) -> Result<RecorderHandle, CoreError> {
    let recorder = Arc::new(RecorderAdapter::new(config)?);
    let query = Arc::new(recorder.query_adapter()?);
    supervisor.start_root_adapter(Arc::clone(&recorder) as Arc<dyn Adapter>)?;
    if let Err(err) = supervisor.start_root_adapter(Arc::clone(&query) as Arc<dyn Adapter>) {
        supervisor.stop_adapter(&recorder.manifest().principal);
        return Err(err);
    }
    Ok(RecorderHandle { recorder, query })
}
