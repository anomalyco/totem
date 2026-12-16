//! The diagnostics adapter itself: configuration, shared state and the [`AdapterApp`] wiring.
//!
//! # Wiring
//!
//! [`build_diagnostics_app`] builds an `AdapterApp` named `wrath-adapter-diagnostics` over
//! [`DiagnosticsConfig::owned_prefix`] with [`DiagnosticsState`] as typed shared state. It:
//!
//! - registers and declares as emitted `device.health@1` and `system.health@1`;
//! - registers, accepts and declares as emitted `diagnostics.export.request@1`;
//! - mounts [`SYSTEM_THING_PATH`] (emits `system.health@1`, accepts
//!   `diagnostics.export.request@1`) and [`HEALTH_THING_PATH`] (emits `device.health@1`);
//! - declares no network egress at all (`egress_none()`);
//! - adds a `/**` receive grant for any schema so the adapter can observe the whole bus.
//!
//! [`SYSTEM_THING_PATH`] and [`HEALTH_THING_PATH`] are the paths used with the default owned
//! prefix. When [`DiagnosticsConfig::with_owned_prefix`] overrides the prefix, the two Things
//! move with it: the system Thing is the owned prefix itself and the health Thing is the
//! `health` segment under it, so the adapter can never try to mount outside what it owns. The
//! root prefix `/` is rejected: it would make the adapter's own-prefix exclusion cover the whole
//! bus and the export handler would be registered on `/**`.
//!
//! # Tasks
//!
//! - **`on_init`** validates the configuration, reads the registered schema list through the
//!   public session API (`ctx.mint_stream_token` + `ctx.open_session` + `session.list_schemas`)
//!   to learn which schemas are `ephemeral`, and emits an initial retained `system.health@1`
//!   fact on [`SYSTEM_THING_PATH`].
//! - **Observer loop (`on_run`)** reads the `/**` observer subscription
//!   (`DeliveryClass::Latest`) and records every event in telemetry. For `EventKind::Fact` only,
//!   it calls `tracker.observe(path, thing_id, schema, receipt time)`. Events on this adapter's
//!   own two Thing paths are ignored entirely, and events whose schema is `ephemeral` are
//!   ignored entirely as well. The loop must never block the bus: it never panics, logs and
//!   continues on errors, and honours shutdown.
//! - **Evaluate loop (`on_run`)** ticks every `evaluate_interval_ms`, calls
//!   `tracker.take_transitions(now)` and emits one `device.health@1` fact on
//!   [`HEALTH_THING_PATH`] per subject whose state differs from the one last published. A
//!   transition whose emit fails stays pending and is retried on the next tick, so a rate-limited
//!   or denied emit never loses a transition. Every `system_health_every_ticks` ticks - and on
//!   the first tick - it emits a retained `system.health@1` fact on [`SYSTEM_THING_PATH`].
//! - **Export handler (`on_request_typed`)** for `diagnostics.export.request@1` builds the
//!   bundle from current state (`include_subjects = false` omits the subject rows;
//!   `max_subjects` truncates them), serializes it with
//!   [`crate::bundle::DiagnosticsBundle::to_json_with_limit`] against
//!   [`DiagnosticsConfig::max_bundle_bytes`], and responds with the **checked** document under
//!   the same schema name.
//!
//! The adapter is strictly passive with respect to other adapters: it is never a Request handler
//! for anything but its own export schema, and it writes no other adapter's state.
//!
//! # What this adapter discloses
//!
//! The adapter observes the whole bus and republishes what it learns on its own two Things and
//! through its own export Request. That is a deliberate trade-off and it has consequences for
//! grants:
//!
//! - **A receive grant on [`HEALTH_THING_PATH`] discloses bus-wide path metadata.** Every
//!   `device.health@1` fact carries the path, Thing id, last schema and activity timing of a
//!   subject Thing, including Things the subscriber holds no grant for.
//! - **A grant to send `diagnostics.export.request@1` discloses the same list in bulk**, plus
//!   the liveness of every tracked subject.
//! - **`device.health@1` is not retained** (a single Thing cannot retain one fact per subject),
//!   so a late subscriber learns the current state from the retained `system.health@1` fact and
//!   from an export instead. `system.health@1` stays retained.
//! - **The bundle is not free of personal data.** Wrath paths are chosen by users and may name
//!   people, rooms or devices. The redactor removes credentials and network addresses; it is not
//!   a privacy filter (see [`crate::redact`]). Treat a grant on the health Thing or on the
//!   export Request as sensitive, exactly like a grant on the paths it summarises.
//! - **Ephemeral schemas are never tracked and never counted.** Facts of an `ephemeral` schema
//!   are live-only; this adapter skips them entirely, so no path, id, schema
//!   name or timing derived from them is republished or exported. When the schema list cannot be
//!   read, the adapter fails closed and observes nothing until a refresh succeeds.
//!
//! # Residual risks
//!
//! - **Reconciliation is grant-filtered.** Forgotten subjects are derived from
//!   `session.list_paths`, which only returns Things visible to this adapter's own grants. A
//!   grant change that hides a path from this adapter therefore also stops it being tracked.
//! - **A subject row is cloned before it is truncated.** The row ceiling is derived from
//!   [`DiagnosticsConfig::max_bundle_bytes`] before the tracker is locked and applied while the
//!   lock is held, but `LivenessTracker::snapshot` itself still clones every tracked row (at
//!   most [`crate::liveness::LivenessPolicy::max_tracked`]). That work runs inside
//!   `tokio::task::spawn_blocking`, so it cannot stall the async runtime; removing the clone
//!   entirely would need a bounded snapshot on the tracker.
//! - **Concurrent exports are refused, not queued.** The handler holds a single permit: a second
//!   export that arrives while one is running is answered with `adapter.error@1` / `rejected`
//!   rather than waiting.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::Semaphore;
use wrath_adapter_sdk::{
    AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult, ThingHandle,
};
use wrath_adapter_sdk::wrath_core::{
    AdapterContext, Delivery, DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob,
    SchemaPattern, ThingRecord,
};

use crate::bundle::{build_bundle, DiagnosticsBundle};
use crate::error::{DiagnosticsError, DiagnosticsResult};
use crate::liveness::{LivenessPolicy, LivenessTracker, SubjectHealth};
use crate::redact::contains_secret_like;
use crate::schemas::{
    device_health_name, device_health_schema, diagnostics_export_request_name, system_health_name,
    system_health_schema, DeviceHealth, DiagnosticsExportRequest, DiagnosticsExportResponse,
    SystemHealth,
};
use crate::telemetry::{TelemetryCollector, TelemetryKind};

/// Default path prefix this adapter owns.
pub const DEFAULT_OWNED_PREFIX: &str = "/adapters/diagnostics";

/// Path of the system Thing that carries retained `system.health@1` facts and accepts
/// `diagnostics.export.request@1` requests.
pub const SYSTEM_THING_PATH: &str = "/adapters/diagnostics";

/// Path of the Thing that carries `device.health@1` facts.
pub const HEALTH_THING_PATH: &str = "/adapters/diagnostics/health";

/// Default evaluation period in milliseconds.
pub const EVALUATE_INTERVAL_MS: u64 = 1_000;

/// Default capacity of the `/**` observer subscription (`DeliveryClass::Latest`).
pub const OBSERVER_CAPACITY: usize = 1_024;

/// Default hard byte cap on a serialized support bundle.
pub const MAX_BUNDLE_BYTES: usize = 512 * 1024;

/// Adapter name used for the manifest and for the bundle's `adapter` field.
const ADAPTER_NAME: &str = "wrath-adapter-diagnostics";

/// Adapter version used for the manifest and for the bundle's `adapter_version` field.
const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default cap on the number of distinct paths and schemas tracked in telemetry.
const DEFAULT_MAX_DISTINCT_TELEMETRY: usize = 256;

/// Glob matching the whole bus, used for the passive observer and its receive grant.
const OBSERVER_GLOB: &str = "/**";

/// Largest accepted [`DiagnosticsConfig::max_bundle_bytes`].
const MAX_BUNDLE_BYTES_CEILING: usize = 16 * 1024 * 1024;

/// Largest accepted [`DiagnosticsConfig::observer_capacity`].
const OBSERVER_CAPACITY_CEILING: usize = 65_536;

/// Largest accepted [`DiagnosticsConfig::max_distinct_telemetry`].
const MAX_DISTINCT_TELEMETRY_CEILING: usize = 65_536;

/// Default multiple of `offline_after_ms` after which an offline subject is forgotten.
const DEFAULT_OFFLINE_EXPIRY_MULTIPLE: u32 = 24;

/// Largest accepted [`DiagnosticsConfig::offline_expiry_multiple`].
const OFFLINE_EXPIRY_MULTIPLE_CEILING: u32 = 4_096;

/// Number of evaluate ticks between two reconciliations against the bus.
const RECONCILE_EVERY_TICKS: u64 = 30;

/// Lifetime of the capability token the adapter mints for its own session.
const SESSION_TOKEN_TTL_SECS: u64 = 300;

/// Conservative estimate of the serialized size of one subject row.
///
/// The row ceiling is derived from [`DiagnosticsConfig::max_bundle_bytes`] before the tracker is
/// locked and applied while the lock is held, so an export never builds or serializes rows that
/// could not fit in the answer. `LivenessTracker::snapshot` itself still clones every tracked
/// row; see the module documentation for that residual cost.
const SUBJECT_ROW_BYTES_ESTIMATE: usize = 320;

/// Configuration for the diagnostics adapter.
#[derive(Debug, Clone)]
pub struct DiagnosticsConfig {
    /// Path prefix this adapter owns. Health Things and the export handler live under it.
    ///
    /// The root prefix `/` is rejected: it would make the adapter's own-path exclusion cover
    /// every path on the bus.
    pub owned_prefix: Path,
    /// Liveness thresholds and tracking bounds.
    pub policy: LivenessPolicy,
    /// Period of the evaluate loop in milliseconds.
    pub evaluate_interval_ms: u64,
    /// Emit a retained `system.health@1` fact every this many ticks (and on the first tick).
    pub system_health_every_ticks: u32,
    /// Hard byte cap on a serialized support bundle. Must be within
    /// `1..=16_777_216`.
    pub max_bundle_bytes: usize,
    /// Capacity of the `/**` observer subscription. Must be within `1..=65_536`.
    pub observer_capacity: usize,
    /// Cap on the number of distinct paths and distinct schemas tracked in telemetry. Must be
    /// within `1..=65_536`.
    pub max_distinct_telemetry: usize,
    /// How many times `policy.offline_after_ms` a subject may stay offline before it is
    /// forgotten. Must be within `1..=4_096`; defaults to `24`.
    pub offline_expiry_multiple: u32,
}

impl DiagnosticsConfig {
    /// Creates a configuration for `policy` with the crate defaults:
    /// [`DEFAULT_OWNED_PREFIX`], [`EVALUATE_INTERVAL_MS`], `system_health_every_ticks = 1`,
    /// [`MAX_BUNDLE_BYTES`], [`OBSERVER_CAPACITY`], `max_distinct_telemetry = 256` and
    /// `offline_expiry_multiple = 24`.
    pub fn new(policy: LivenessPolicy) -> Self {
        Self {
            owned_prefix: Path::new(DEFAULT_OWNED_PREFIX).expect("static owned prefix is valid"),
            policy,
            evaluate_interval_ms: EVALUATE_INTERVAL_MS,
            system_health_every_ticks: 1,
            max_bundle_bytes: MAX_BUNDLE_BYTES,
            observer_capacity: OBSERVER_CAPACITY,
            max_distinct_telemetry: DEFAULT_MAX_DISTINCT_TELEMETRY,
            offline_expiry_multiple: DEFAULT_OFFLINE_EXPIRY_MULTIPLE,
        }
    }

    /// Overrides the evaluation period in milliseconds.
    pub fn with_evaluate_interval_ms(self, ms: u64) -> Self {
        Self {
            evaluate_interval_ms: ms,
            ..self
        }
    }

    /// Overrides how many evaluate ticks pass between retained `system.health@1` facts.
    pub fn with_system_health_every_ticks(self, n: u32) -> Self {
        Self {
            system_health_every_ticks: n,
            ..self
        }
    }

    /// Overrides the owned path prefix.
    pub fn with_owned_prefix(self, prefix: Path) -> Self {
        Self {
            owned_prefix: prefix,
            ..self
        }
    }

    /// Overrides the hard byte cap on a serialized support bundle.
    pub fn with_max_bundle_bytes(self, bytes: usize) -> Self {
        Self {
            max_bundle_bytes: bytes,
            ..self
        }
    }

    /// Overrides how many times `policy.offline_after_ms` a subject may stay offline before it
    /// is forgotten.
    pub fn with_offline_expiry_multiple(self, multiple: u32) -> Self {
        Self {
            offline_expiry_multiple: multiple,
            ..self
        }
    }
}

/// Shared state of the running diagnostics adapter.
///
/// All state is in-memory and owned by this adapter: the core stores nothing. Locks are
/// [`parking_lot::Mutex`] and are never held across an `await`. Lock order, whenever two locks
/// are held at once, is `tracker` then `pending` then `telemetry`.
pub struct DiagnosticsState {
    /// Validated configuration.
    config: Arc<DiagnosticsConfig>,
    /// Per-subject liveness tracker.
    tracker: Mutex<LivenessTracker>,
    /// Bounded bus telemetry collector.
    telemetry: Mutex<TelemetryCollector>,
    /// Transitions that have been classified but not yet published, keyed by subject path
    /// (ordered, never hash-iterated). Never holds more entries than the tracker.
    pending: Mutex<BTreeMap<String, SubjectHealth>>,
    /// Names of the schemas registered as `ephemeral`. `None` means "not known yet", which
    /// fails closed: nothing is observed until a refresh succeeds.
    ephemeral_schemas: Mutex<Option<BTreeSet<String>>>,
    /// Single permit guarding the export handler, so only one export runs at a time.
    export_permit: Arc<Semaphore>,
    /// Path of this adapter's system Thing.
    system_path: Path,
    /// Path of this adapter's health Thing.
    health_path: Path,
    /// Timestamp the adapter started, used to report `uptime_ms`.
    started_at: DateTime<Utc>,
}

/// Local observation time, independent of the clock that produced a fact.
struct ReceiptTime(DateTime<Utc>);

impl ReceiptTime {
    fn now() -> Self {
        Self(Utc::now())
    }
}

impl DiagnosticsState {
    /// Builds the shared state for `config`, validating the liveness policy first.
    fn new(config: DiagnosticsConfig) -> DiagnosticsResult<Self> {
        validate_config(&config)?;
        let tracker = LivenessTracker::new(config.policy.clone())?;
        let telemetry = TelemetryCollector::new(config.max_distinct_telemetry);
        let system_path = config.owned_prefix.clone();
        let health_path = health_thing_path(&system_path)?;
        Ok(Self {
            config: Arc::new(config),
            tracker: Mutex::new(tracker),
            telemetry: Mutex::new(telemetry),
            pending: Mutex::new(BTreeMap::new()),
            ephemeral_schemas: Mutex::new(None),
            export_permit: Arc::new(Semaphore::new(1)),
            system_path,
            health_path,
            started_at: Utc::now(),
        })
    }

    /// Returns `true` when `path` is one of this adapter's own two Thing paths.
    fn is_own_thing(&self, path: &str) -> bool {
        path == self.system_path.as_str() || path == self.health_path.as_str()
    }

    /// Records the names of the schemas registered as `ephemeral`.
    fn set_ephemeral_schemas(&self, names: BTreeSet<String>) {
        *self.ephemeral_schemas.lock() = Some(names);
    }

    /// Returns `true` when `schema` is known to be `ephemeral`, or when the schema list has not
    /// been read yet (fail closed).
    fn skips_schema(&self, schema: &str) -> bool {
        match self.ephemeral_schemas.lock().as_ref() {
            Some(names) => names.contains(schema),
            None => true,
        }
    }

    /// Records one observed bus event: in telemetry, and in the liveness tracker for facts
    /// emitted by anything other than this adapter's own two Things.
    ///
    /// Events on this adapter's own two Thing paths and events whose schema is `ephemeral` are
    /// ignored entirely, so this adapter never republishes or counts them.
    ///
    /// Count silence from local receipt, including for delayed and retained facts.
    fn record_event(&self, event: &Event) {
        if self.is_own_thing(event.path.as_str()) {
            return;
        }
        if self.skips_schema(event.schema.as_str()) {
            return;
        }

        let received = ReceiptTime::now();
        let kind = telemetry_kind(&event.kind);
        self.telemetry
            .lock()
            .record(event.path.as_str(), event.schema.as_str(), kind, received.0);

        if !matches!(event.kind, EventKind::Fact) {
            return;
        }
        let thing_id = event.thing_id.to_string();
        self.tracker.lock().observe(
            event.path.as_str(),
            &thing_id,
            event.schema.as_str(),
            received.0,
        );
    }

    /// Merges freshly classified transitions into the pending set and returns everything that
    /// still has to be published, sorted by subject path.
    ///
    /// The pending set is pruned to the tracked subjects, so it never outlives the tracker and
    /// stays bounded by the tracked subject count.
    fn merge_transitions(&self, transitions: Vec<SubjectHealth>) -> Vec<SubjectHealth> {
        let tracker = self.tracker.lock();
        let mut pending = self.pending.lock();
        for subject in transitions {
            pending.insert(subject.subject_path.clone(), subject);
        }
        pending.retain(|path, _| tracker.state_for(path).is_some());
        pending.values().cloned().collect()
    }

    /// Drops the pending transitions whose emit succeeded.
    fn mark_published(&self, published: &[String]) {
        let mut pending = self.pending.lock();
        for path in published {
            pending.remove(path);
        }
    }

    /// Forgets every tracked subject whose path is no longer mounted and every subject that has
    /// been silent for longer than the configured expiry.
    ///
    /// The expiry is derived from elapsed time rather than from the last classified state, so a
    /// subject is expired whether or not a tick has classified it yet: `expiry_ms` is at least
    /// `offline_after_ms`, so anything past it is offline by definition.
    fn reconcile(&self, mounted: Option<&[ThingRecord]>, now: DateTime<Utc>) {
        let expiry_ms = self
            .config
            .policy
            .offline_after_ms
            .saturating_mul(u64::from(self.config.offline_expiry_multiple));

        let mut victims: Vec<String> = Vec::new();
        {
            let tracker = self.tracker.lock();
            for row in tracker.snapshot() {
                let unmounted = match mounted {
                    Some(records) => !records.iter().any(|record| {
                        record.primary_path.as_str() == row.subject_path
                            || record
                                .aliases
                                .iter()
                                .any(|alias| alias.as_str() == row.subject_path)
                    }),
                    // Without a trustworthy view of the bus nothing is forgotten for being
                    // unmounted; only the local expiry rule applies.
                    None => false,
                };
                let expired = elapsed_ms(row.last_seen, now) > expiry_ms;
                if unmounted || expired {
                    victims.push(row.subject_path);
                }
            }
        }

        if victims.is_empty() {
            return;
        }
        let mut tracker = self.tracker.lock();
        let mut pending = self.pending.lock();
        for path in &victims {
            tracker.forget(path);
            pending.remove(path);
        }
        tracing::debug!(
            forgotten = victims.len(),
            "diagnostics forgot subjects that are unmounted or expired"
        );
    }

    /// Returns the aggregate `system.health@1` payload as of `now`.
    fn system_health(&self, now: DateTime<Utc>) -> SystemHealth {
        let (tracked, online, stale, offline, state, evicted) = {
            let tracker = self.tracker.lock();
            let (online, stale, offline) = tracker.counts();
            (
                tracker.len(),
                online,
                stale,
                offline,
                tracker.worst_state(),
                tracker.evicted_total(),
            )
        };
        let observed_events = self.telemetry.lock().snapshot().observed_events;
        SystemHealth {
            state,
            tracked_subjects: tracked,
            online,
            stale,
            offline,
            evicted_subjects: evicted,
            observed_events,
            uptime_ms: uptime_ms(self.started_at, now),
            evaluated_at: now,
        }
    }

    /// Largest number of subject rows an export may build, derived from the bundle byte cap.
    fn row_ceiling(&self) -> usize {
        (self.config.max_bundle_bytes / SUBJECT_ROW_BYTES_ESTIMATE).max(1)
    }

    /// Builds the support bundle for `request` from the current state.
    fn export_bundle(
        &self,
        request: &DiagnosticsExportRequest,
        now: DateTime<Utc>,
    ) -> DiagnosticsBundle {
        let system = self.system_health(now);
        let bus = self.telemetry.lock().snapshot();
        let subjects = if request.include_subjects {
            let ceiling = self.row_ceiling();
            let mut rows = {
                let tracker = self.tracker.lock();
                let mut rows = tracker.snapshot();
                rows.truncate(ceiling);
                rows
            };
            if let Some(max) = request.max_subjects {
                rows.truncate(usize::try_from(max).unwrap_or(usize::MAX));
            }
            rows
        } else {
            Vec::new()
        };
        build_bundle(
            now,
            ADAPTER_NAME,
            ADAPTER_VERSION,
            &self.config.policy,
            &system,
            &bus,
            &subjects,
        )
    }
}

/// Builds the runnable diagnostics [`AdapterApp`].
///
/// See the module documentation for the full wiring: schemas, mounted Things, grants, the
/// observer loop, the evaluate loop and the export Request handler. The returned app is an
/// ordinary adapter built only from the public `wrath-adapter-sdk` API.
///
/// A receive grant on the health Thing, and a grant to send `diagnostics.export.request@1`,
/// both disclose bus-wide path metadata (subject paths, Thing ids, schema names and activity
/// timing of every tracked Thing). Treat them as sensitive grants.
///
/// Returns an SDK error when `config` is unusable (for example an invalid
/// [`LivenessPolicy`], an unparseable owned prefix or the root prefix `/`).
pub fn build_diagnostics_app(
    config: DiagnosticsConfig,
) -> SdkResult<Arc<AdapterApp<DiagnosticsState>>> {
    let system_path = config.owned_prefix.clone();
    let health_path = health_thing_path(&system_path)?;
    let request_glob = owned_glob(&system_path);
    let state = DiagnosticsState::new(config).map_err(SdkError::from)?;

    let app = AdapterApp::builder(ADAPTER_NAME, system_path.as_str())?
        .with_state(state)
        .version(ADAPTER_VERSION)
        .egress_none()
        .register_schemas([device_health_schema(), system_health_schema()])
        .emit_schemas([device_health_name(), system_health_name()])
        .mount_thing(
            system_path.as_str(),
            vec![system_health_name()],
            vec![diagnostics_export_request_name()],
        )?
        .mount_thing(health_path.as_str(), vec![device_health_name()], Vec::new())?
        .allow_receive(OBSERVER_GLOB, SchemaPattern::Any)?
        .on_init(|rt: AdapterRuntime<DiagnosticsState>| async move { run_init(rt).await })
        .on_run(|rt: AdapterRuntime<DiagnosticsState>| async move { run_observer_loop(rt).await })
        .on_run(|rt: AdapterRuntime<DiagnosticsState>| async move { run_evaluate_loop(rt).await })
        .on_request_typed::<DiagnosticsExportRequest, _, _>(
            request_glob,
            |req: RequestContext<DiagnosticsState>, request: DiagnosticsExportRequest| async move {
                handle_export(req.state_arc(), request).await
            },
        )?
        .build()?;

    Ok(Arc::new(app))
}

/// Answers one `diagnostics.export.request@1` request.
///
/// The whole build-and-serialize pipeline runs inside [`tokio::task::spawn_blocking`], so its
/// CPU-bound work (regex passes, three serialization passes) never occupies an async worker, and
/// a single permit guarantees that only one export runs at a time: a second export that arrives
/// while one is running is refused with `adapter.error@1` / `rejected` instead of queuing.
async fn handle_export(
    state: Arc<DiagnosticsState>,
    request: DiagnosticsExportRequest,
) -> SdkResult<HandlerResponse> {
    let permit = Arc::clone(&state.export_permit)
        .try_acquire_owned()
        .map_err(|_| {
            SdkError::from(DiagnosticsError::Rejected(
                "a diagnostics export is already running".to_string(),
            ))
        })?;
    let limit = state.config.max_bundle_bytes;
    let now = Utc::now();
    let worker_state = Arc::clone(&state);

    let payload = tokio::task::spawn_blocking(move || {
        // The permit is released only when the blocking work is finished.
        let _permit = permit;
        checked_export_payload(&worker_state, &request, now, limit)
    })
    .await
    .map_err(|err| {
        SdkError::from(DiagnosticsError::Rejected(format!(
            "the diagnostics export task did not complete: {err}"
        )))
    })??;

    Ok(HandlerResponse::with_schema(
        diagnostics_export_request_name(),
        payload,
    ))
}

/// Builds the bundle, runs it through the fail-closed serializer and returns the exact payload
/// that is put on the wire.
///
/// The gated text - not the struct that produced it - is what gets answered: it is parsed back
/// into a [`DiagnosticsBundle`] and re-serialized into the response payload, and
/// [`contains_secret_like`] is then run on the exact wire payload string. Anything the crate's
/// own detector still matches fails closed with
/// [`crate::error::DiagnosticsError::RedactionFailed`] and nothing is emitted.
fn checked_export_payload(
    state: &DiagnosticsState,
    request: &DiagnosticsExportRequest,
    now: DateTime<Utc>,
    limit: usize,
) -> DiagnosticsResult<Value> {
    let bundle = state.export_bundle(request, now);
    let text = bundle.to_json_with_limit(limit)?;
    let checked: DiagnosticsBundle = serde_json::from_str(&text)?;
    let payload = serde_json::to_value(&DiagnosticsExportResponse {
        ok: true,
        bundle: checked,
    })?;
    let wire = serde_json::to_string(&payload)?;
    if contains_secret_like(&wire) {
        return Err(DiagnosticsError::RedactionFailed(
            "secret-like content survived redaction on the wire payload".to_string(),
        ));
    }
    Ok(payload)
}

/// Startup hook: re-validates the configuration, reads the registered schema list through the
/// public session API and publishes the initial retained `system.health@1` fact on the system
/// Thing.
async fn run_init(rt: AdapterRuntime<DiagnosticsState>) -> SdkResult<()> {
    let state = rt.state_arc();
    validate_config(&state.config).map_err(SdkError::from)?;
    let system_path = state.config.owned_prefix.clone();
    let Some(thing) = rt.thing(system_path.as_str()) else {
        return Err(SdkError::Protocol(format!(
            "diagnostics system Thing '{system_path}' is not mounted"
        )));
    };
    let now = Utc::now();
    refresh_bus_view(rt.ctx(), &state, now);
    thing.emit_typed(&state.system_health(now))?;
    tracing::debug!(path = %system_path, "published initial system.health@1");
    Ok(())
}

/// Passive observer loop: records every foreign event in telemetry and every foreign fact in the
/// liveness tracker. It never blocks the bus (`DeliveryClass::Latest`) and honours shutdown.
async fn run_observer_loop(rt: AdapterRuntime<DiagnosticsState>) -> SdkResult<()> {
    let state = rt.state_arc();
    let capacity = state.config.observer_capacity;
    let subscription =
        rt.subscribe_observer(OBSERVER_GLOB, SchemaPattern::Any, DeliveryClass::Latest { capacity })?;
    let mut shutdown = rt.shutdown();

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
            maybe_delivery = subscription.recv() => {
                let Some(delivery) = maybe_delivery else {
                    break;
                };
                let Delivery { event, ack } = delivery;
                state.record_event(&event);
                if let Some(handle) = ack {
                    handle.ack();
                }
            }
        }
    }

    tracing::debug!("diagnostics observer loop stopped");
    Ok(())
}

/// Evaluate loop: classifies every tracked subject, emits one `device.health@1` fact per state
/// change that has not been published yet and a retained `system.health@1` fact on the configured
/// cadence.
///
/// Publication is tracked by [`LivenessTracker::take_transitions`], not by the state stored in
/// the tracker, so the loop announces every transition exactly once: the initial `online` fact
/// for a newly observed subject, each `stale` / `offline` degradation, and the `online` fact after
/// a recovery. Because `take_transitions` records a transition as published before it is sent,
/// every tick merges its result into the adapter's pending set and drops a subject from that set
/// only once its emit succeeded, so a rate-limited or denied emit is retried on the next tick
/// instead of being lost.
async fn run_evaluate_loop(rt: AdapterRuntime<DiagnosticsState>) -> SdkResult<()> {
    let state = rt.state_arc();
    let interval = Duration::from_millis(state.config.evaluate_interval_ms.max(1));
    let every = u64::from(state.config.system_health_every_ticks.max(1));

    let system_path = state.config.owned_prefix.clone();
    let health_path = health_thing_path(&system_path).map_err(SdkError::from)?;
    let Some(system_thing) = rt.thing(system_path.as_str()) else {
        return Err(SdkError::Protocol(format!(
            "diagnostics system Thing '{system_path}' is not mounted"
        )));
    };
    let Some(health_thing) = rt.thing(health_path.as_str()) else {
        return Err(SdkError::Protocol(format!(
            "diagnostics health Thing '{health_path}' is not mounted"
        )));
    };

    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut tick: u64 = 0;
    let mut shutdown = rt.shutdown();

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
            _ = ticker.tick() => {
                let now = Utc::now();
                if tick.is_multiple_of(RECONCILE_EVERY_TICKS) {
                    refresh_bus_view(rt.ctx(), &state, now);
                }

                let transitions = state.tracker.lock().take_transitions(now);
                let to_publish = state.merge_transitions(transitions);
                let mut published: Vec<String> = Vec::new();
                for subject in &to_publish {
                    if emit_device_health(&health_thing, subject, now) {
                        published.push(subject.subject_path.clone());
                    }
                }
                state.mark_published(&published);

                if tick.is_multiple_of(every) {
                    emit_system_health(&system_thing, &state, now);
                }
                tick = tick.saturating_add(1);
            }
        }
    }

    tracing::debug!("diagnostics evaluate loop stopped");
    Ok(())
}

/// Refreshes the adapter's cached view of the bus through the public session API: which schemas
/// are `ephemeral`, and which paths are still mounted.
///
/// Every failure is logged and leaves the previous view in place, except for the schema list:
/// until it has been read once, the adapter observes nothing at all (fail closed).
fn refresh_bus_view(ctx: &AdapterContext, state: &DiagnosticsState, now: DateTime<Utc>) {
    let token = match ctx.mint_stream_token(
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any,
        SESSION_TOKEN_TTL_SECS,
    ) {
        Ok(token) => token,
        Err(err) => {
            tracing::warn!(error = %err, "Diagnostics could not get access to the hub's devices");
            return;
        }
    };
    let session = match ctx.open_session(&token) {
        Ok(session) => session,
        Err(err) => {
            tracing::warn!(error = %err, "Diagnostics could not connect to the hub");
            return;
        }
    };

    match session.list_schemas() {
        Ok(schemas) => {
            let names: BTreeSet<String> = schemas
                .iter()
                .filter(|schema| schema.ephemeral)
                .map(|schema| schema.name.as_str().to_string())
                .collect();
            state.set_ephemeral_schemas(names);
        }
        Err(err) => {
            tracing::warn!(error = %err, "Diagnostics could not list the kinds of readings the hub knows");
        }
    }

    match session.list_paths() {
        Ok(records) => state.reconcile(Some(&records), now),
        Err(err) => {
            tracing::warn!(error = %err, "Diagnostics could not list the hub's devices");
            state.reconcile(None, now);
        }
    }
}

/// Emits one `device.health@1` fact for `subject`, returning `true` when the emit succeeded.
///
/// A failed emit is logged and returns `false`, which leaves the transition pending so the next
/// tick retries it.
fn emit_device_health(thing: &ThingHandle, subject: &SubjectHealth, now: DateTime<Utc>) -> bool {
    let payload = DeviceHealth {
        subject_path: subject.subject_path.clone(),
        subject_thing_id: subject.subject_thing_id.clone(),
        state: subject.state,
        last_seen: subject.last_seen,
        missed_intervals: subject.missed_intervals,
        observed_events: subject.observed_events,
        last_schema: subject.last_schema.clone(),
        evaluated_at: now,
    };
    match thing.emit_typed(&payload) {
        Ok(_) => true,
        Err(err) => {
            tracing::warn!(
                subject = %subject.subject_path,
                error = %err,
                "Could not publish a device's health; it is published once the hub can"
            );
            false
        }
    }
}

/// Emits one retained `system.health@1` fact, logging and continuing on failure.
fn emit_system_health(thing: &ThingHandle, state: &DiagnosticsState, now: DateTime<Utc>) {
    if let Err(err) = thing.emit_typed(&state.system_health(now)) {
        tracing::warn!(error = %err, "Could not publish the hub's health");
    }
}

/// Validates every configuration bound the adapter relies on.
fn validate_config(config: &DiagnosticsConfig) -> DiagnosticsResult<()> {
    config.policy.validate()?;
    if config.owned_prefix.as_str() == "/" {
        return Err(DiagnosticsError::InvalidConfig(
            "owned_prefix must not be the root path: it would exclude the whole bus".to_string(),
        ));
    }
    if config.evaluate_interval_ms == 0 {
        return Err(DiagnosticsError::InvalidConfig(
            "evaluate_interval_ms must be at least 1".to_string(),
        ));
    }
    if config.system_health_every_ticks == 0 {
        return Err(DiagnosticsError::InvalidConfig(
            "system_health_every_ticks must be at least 1".to_string(),
        ));
    }
    if config.observer_capacity == 0 || config.observer_capacity > OBSERVER_CAPACITY_CEILING {
        return Err(DiagnosticsError::InvalidConfig(format!(
            "observer_capacity must be within 1..={OBSERVER_CAPACITY_CEILING}"
        )));
    }
    if config.max_bundle_bytes == 0 || config.max_bundle_bytes > MAX_BUNDLE_BYTES_CEILING {
        return Err(DiagnosticsError::InvalidConfig(format!(
            "max_bundle_bytes must be within 1..={MAX_BUNDLE_BYTES_CEILING}"
        )));
    }
    if config.max_distinct_telemetry == 0
        || config.max_distinct_telemetry > MAX_DISTINCT_TELEMETRY_CEILING
    {
        return Err(DiagnosticsError::InvalidConfig(format!(
            "max_distinct_telemetry must be within 1..={MAX_DISTINCT_TELEMETRY_CEILING}"
        )));
    }
    if config.offline_expiry_multiple == 0
        || config.offline_expiry_multiple > OFFLINE_EXPIRY_MULTIPLE_CEILING
    {
        return Err(DiagnosticsError::InvalidConfig(format!(
            "offline_expiry_multiple must be within 1..={OFFLINE_EXPIRY_MULTIPLE_CEILING}"
        )));
    }
    Ok(())
}

/// Returns the path of the health Thing for `prefix`.
fn health_thing_path(prefix: &Path) -> DiagnosticsResult<Path> {
    let raw = if prefix.as_str() == "/" {
        "/health".to_string()
    } else {
        format!("{}/health", prefix.as_str())
    };
    Path::new(raw).map_err(|err| {
        DiagnosticsError::InvalidConfig(format!(
            "owned prefix '{prefix}' does not yield a valid health Thing path: {err}"
        ))
    })
}

/// Returns the glob covering everything this adapter owns under `prefix`.
fn owned_glob(prefix: &Path) -> String {
    if prefix.as_str() == "/" {
        OBSERVER_GLOB.to_string()
    } else {
        format!("{}/**", prefix.as_str())
    }
}

/// Maps a core [`EventKind`] onto the telemetry kind.
fn telemetry_kind(kind: &EventKind) -> TelemetryKind {
    match kind {
        EventKind::Fact => TelemetryKind::Fact,
        EventKind::Request { .. } => TelemetryKind::Request,
        EventKind::Response { .. } => TelemetryKind::Response,
        EventKind::Rejection { .. } => TelemetryKind::Other,
    }
}

/// Milliseconds elapsed between `started_at` and `now`, never negative and never overflowing.
fn uptime_ms(started_at: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    let elapsed = now.signed_duration_since(started_at).num_milliseconds();
    u64::try_from(elapsed.max(0)).unwrap_or(u64::MAX)
}

/// Milliseconds elapsed from `from` to `to`, clamped to `0` when `to` precedes `from`.
fn elapsed_ms(from: DateTime<Utc>, to: DateTime<Utc>) -> u64 {
    let millis = to.signed_duration_since(from).num_milliseconds();
    u64::try_from(millis.max(0)).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::liveness::HealthState;
    use wrath_adapter_sdk::schemas;
    use wrath_adapter_sdk::testing::TestHarness;
    use wrath_adapter_sdk::wrath_core::{
        Adapter, BusAction, CorrelationId, EgressRule, GrantTarget, Origin, PrincipalId,
        SandboxCapability, SchemaName, ThingId,
    };

    /// A short, deterministic policy that does not depend on any other module's defaults.
    fn test_policy() -> LivenessPolicy {
        LivenessPolicy {
            stale_after_ms: 50,
            offline_after_ms: 150,
            expected_interval_ms: Some(25),
            max_tracked: 64,
        }
    }

    fn test_config() -> DiagnosticsConfig {
        DiagnosticsConfig::new(test_policy())
            .with_evaluate_interval_ms(20)
            .with_system_health_every_ticks(1)
    }

    /// A configuration whose thresholds are wide enough that a freshly observed subject is always
    /// published as `online` before it can degrade, so the initial publication is asserted
    /// directly instead of raced against the first degradation.
    fn wide_test_config() -> DiagnosticsConfig {
        DiagnosticsConfig::new(LivenessPolicy {
            stale_after_ms: 500,
            offline_after_ms: 1_500,
            expected_interval_ms: Some(100),
            max_tracked: 64,
        })
        .with_evaluate_interval_ms(20)
        .with_system_health_every_ticks(1)
    }

    /// A state whose schema view is known and empty, as it is after a successful refresh.
    fn test_state() -> DiagnosticsState {
        let state = DiagnosticsState::new(test_config()).expect("test configuration is valid");
        state.set_ephemeral_schemas(BTreeSet::new());
        state
    }

    fn test_schema() -> SchemaName {
        SchemaName::parse("test.reading@1").expect("static schema name is valid")
    }

    fn fact_at(path: &str, at: DateTime<Utc>) -> Event {
        let parsed = Path::new(path).expect("test path is valid");
        let mut event = Event::fact(
            ThingId::mint(),
            parsed,
            test_schema(),
            serde_json::json!({ "value": 1 }),
            PrincipalId::root(),
            Origin::Adapter,
        );
        event.timestamp = at;
        event
    }

    #[test]
    fn config_new_uses_the_documented_defaults() {
        let config = DiagnosticsConfig::new(test_policy());
        assert_eq!(config.owned_prefix.as_str(), DEFAULT_OWNED_PREFIX);
        assert_eq!(config.evaluate_interval_ms, EVALUATE_INTERVAL_MS);
        assert_eq!(config.system_health_every_ticks, 1);
        assert_eq!(config.max_bundle_bytes, MAX_BUNDLE_BYTES);
        assert_eq!(config.observer_capacity, OBSERVER_CAPACITY);
        assert_eq!(config.max_distinct_telemetry, 256);
        assert_eq!(config.offline_expiry_multiple, 24);
        assert_eq!(config.policy, test_policy());
    }

    #[test]
    fn config_builders_override_only_their_field() {
        let prefix = Path::new("/test/diagnostics").expect("test path is valid");
        let config = DiagnosticsConfig::new(test_policy())
            .with_evaluate_interval_ms(25)
            .with_system_health_every_ticks(4)
            .with_owned_prefix(prefix.clone())
            .with_max_bundle_bytes(1_024)
            .with_offline_expiry_multiple(3);
        assert_eq!(config.evaluate_interval_ms, 25);
        assert_eq!(config.system_health_every_ticks, 4);
        assert_eq!(config.owned_prefix, prefix);
        assert_eq!(config.max_bundle_bytes, 1_024);
        assert_eq!(config.offline_expiry_multiple, 3);
        assert_eq!(config.observer_capacity, OBSERVER_CAPACITY);
        assert_eq!(config.max_distinct_telemetry, 256);
    }

    #[test]
    fn default_paths_are_derived_from_the_default_owned_prefix() {
        let config = DiagnosticsConfig::new(test_policy());
        assert_eq!(config.owned_prefix.as_str(), SYSTEM_THING_PATH);
        let health = health_thing_path(&config.owned_prefix).expect("health path is valid");
        assert_eq!(health.as_str(), HEALTH_THING_PATH);
        assert_eq!(owned_glob(&config.owned_prefix), "/adapters/diagnostics/**");
    }

    #[test]
    fn derived_paths_follow_a_custom_owned_prefix() {
        let prefix = Path::new("/test/diagnostics").expect("test path is valid");
        let health = health_thing_path(&prefix).expect("health path is valid");
        assert_eq!(health.as_str(), "/test/diagnostics/health");
        assert_eq!(owned_glob(&prefix), "/test/diagnostics/**");

        let root = Path::new("/").expect("root path is valid");
        assert_eq!(
            health_thing_path(&root).expect("health path is valid").as_str(),
            "/health"
        );
        assert_eq!(owned_glob(&root), OBSERVER_GLOB);
    }

    #[test]
    fn invalid_policy_is_rejected() {
        let policy = LivenessPolicy {
            stale_after_ms: 0,
            ..test_policy()
        };
        let err = build_diagnostics_app(DiagnosticsConfig::new(policy))
            .err()
            .expect("invalid policy must be rejected");
        assert_eq!(err.error_code(), "invalid_config");
    }

    #[test]
    fn zero_bounds_are_rejected() {
        for config in [
            DiagnosticsConfig::new(test_policy()).with_evaluate_interval_ms(0),
            DiagnosticsConfig::new(test_policy()).with_system_health_every_ticks(0),
            DiagnosticsConfig::new(test_policy()).with_max_bundle_bytes(0),
            DiagnosticsConfig::new(test_policy()).with_offline_expiry_multiple(0),
            DiagnosticsConfig {
                observer_capacity: 0,
                ..DiagnosticsConfig::new(test_policy())
            },
            DiagnosticsConfig {
                max_distinct_telemetry: 0,
                ..DiagnosticsConfig::new(test_policy())
            },
        ] {
            let err = build_diagnostics_app(config)
                .err()
                .expect("out-of-range configuration must be rejected");
            assert_eq!(err.error_code(), "invalid_config");
        }
    }

    #[test]
    fn upper_bounds_are_rejected() {
        for config in [
            DiagnosticsConfig::new(test_policy())
                .with_max_bundle_bytes(MAX_BUNDLE_BYTES_CEILING.saturating_add(1)),
            DiagnosticsConfig {
                observer_capacity: OBSERVER_CAPACITY_CEILING.saturating_add(1),
                ..DiagnosticsConfig::new(test_policy())
            },
            DiagnosticsConfig {
                max_distinct_telemetry: MAX_DISTINCT_TELEMETRY_CEILING.saturating_add(1),
                ..DiagnosticsConfig::new(test_policy())
            },
            DiagnosticsConfig::new(test_policy())
                .with_offline_expiry_multiple(OFFLINE_EXPIRY_MULTIPLE_CEILING.saturating_add(1)),
        ] {
            let err = build_diagnostics_app(config)
                .err()
                .expect("out-of-range configuration must be rejected");
            assert_eq!(err.error_code(), "invalid_config");
        }
    }

    #[test]
    fn the_root_owned_prefix_is_rejected() {
        let root = Path::new("/").expect("root path is valid");
        let err = build_diagnostics_app(DiagnosticsConfig::new(test_policy()).with_owned_prefix(root))
            .err()
            .expect("the root owned prefix must be rejected");
        assert_eq!(err.error_code(), "invalid_config");
    }

    #[test]
    fn manifest_declares_schemas_grants_and_no_egress() {
        let app = build_diagnostics_app(test_config()).expect("app builds");
        let manifest = app.manifest();

        assert_eq!(manifest.name, ADAPTER_NAME);
        assert_eq!(manifest.version, ADAPTER_VERSION);
        assert_eq!(manifest.owned_prefix.as_str(), DEFAULT_OWNED_PREFIX);
        assert_eq!(
            manifest.sandbox,
            vec![SandboxCapability::Egress(EgressRule::None)]
        );

        for name in [
            device_health_name(),
            system_health_name(),
            diagnostics_export_request_name(),
        ] {
            assert!(
                manifest.schemas_emitted.contains(&name),
                "expected {name} to be declared as emitted"
            );
        }
        assert!(manifest
            .schemas_accepted
            .contains(&diagnostics_export_request_name()));

        let observer_grant = manifest
            .bus_grants
            .iter()
            .find(|grant| {
                grant.action == BusAction::Receive
                    && grant.schema == SchemaPattern::Any
                    && matches!(&grant.target, GrantTarget::PathGlob(glob) if glob.as_str() == OBSERVER_GLOB)
            })
            .expect("a /** receive grant for any schema must be declared");
        assert_eq!(observer_grant.principal.as_str(), "/adapters/wrath-adapter-diagnostics");
    }

    #[test]
    fn record_event_tracks_foreign_facts_only() {
        let state = test_state();
        let now = Utc::now();

        state.record_event(&fact_at("/test/thing-a", now));
        assert_eq!(state.tracker.lock().len(), 1);
        assert_eq!(
            state.tracker.lock().state_for("/test/thing-a"),
            Some(HealthState::Online)
        );

        // The adapter's own two Things are neither tracked nor counted.
        state.record_event(&fact_at(HEALTH_THING_PATH, now));
        state.record_event(&fact_at(SYSTEM_THING_PATH, now));
        assert_eq!(state.tracker.lock().len(), 1);

        let telemetry = state.telemetry.lock().snapshot();
        assert_eq!(telemetry.observed_events, 1);
        assert_eq!(telemetry.observed_facts, 1);
        assert_eq!(telemetry.distinct_paths, 1);
    }

    #[test]
    fn record_event_tracks_a_foreign_thing_under_the_owned_prefix() {
        let state = test_state();
        let now = Utc::now();

        // Only the adapter's own two exact Thing paths are excluded, not the whole prefix.
        state.record_event(&fact_at("/adapters/diagnostics/other", now));
        assert_eq!(state.tracker.lock().len(), 1);
        assert_eq!(
            state.tracker.lock().state_for("/adapters/diagnostics/other"),
            Some(HealthState::Online)
        );
    }

    #[test]
    fn record_event_skips_ephemeral_schemas() {
        let state = test_state();
        state.set_ephemeral_schemas(BTreeSet::from(["test.reading@1".to_string()]));
        let now = Utc::now();

        state.record_event(&fact_at("/test/thing-a", now));
        assert!(state.tracker.lock().is_empty());
        assert_eq!(state.telemetry.lock().snapshot().observed_events, 0);
    }

    #[test]
    fn record_event_ignores_everything_until_the_schema_list_is_known() {
        let state = DiagnosticsState::new(test_config()).expect("test configuration is valid");
        state.record_event(&fact_at("/test/thing-a", Utc::now()));
        assert!(
            state.tracker.lock().is_empty(),
            "an unknown schema list must fail closed"
        );
        assert_eq!(state.telemetry.lock().snapshot().observed_events, 0);
    }

    #[test]
    fn record_event_ignores_non_facts_for_tracking() {
        let state = test_state();
        let now = Utc::now();
        let mut request = fact_at("/test/thing-b", now);
        request.kind = EventKind::Request {
            correlation_id: CorrelationId::mint(),
            deadline_ms: 1_000,
        };

        state.record_event(&request);
        assert!(state.tracker.lock().is_empty());

        let telemetry = state.telemetry.lock().snapshot();
        assert_eq!(telemetry.observed_events, 1);
        assert_eq!(telemetry.observed_requests, 1);
        assert_eq!(telemetry.observed_facts, 0);
    }

    #[test]
    fn replayed_facts_start_a_fresh_liveness_interval_at_receipt() {
        let state = test_state();
        let before = Utc::now();
        state.record_event(&fact_at(
            "/test/thing-a",
            before - chrono::Duration::days(1),
        ));
        let after = Utc::now();
        state.reconcile(None, after);
        let observed = state.tracker.lock().snapshot();
        assert_eq!(observed.len(), 1);
        assert!((before..=after).contains(&observed[0].last_seen));
        assert_eq!(observed[0].state, HealthState::Online);
        assert_eq!(
            state.telemetry.lock().snapshot().last_seen,
            Some(observed[0].last_seen)
        );
    }

    #[test]
    fn a_future_dated_fact_cannot_keep_a_subject_online() {
        let state = test_state();
        let before = Utc::now();
        let future = before + chrono::Duration::hours(24);

        state.record_event(&fact_at("/test/thing-a", future));
        let after = Utc::now();

        // The tracker only ever sees the receipt time, never the emitter's timestamp.
        let observed = state.tracker.lock().snapshot();
        assert_eq!(observed.len(), 1);
        assert!(
            observed[0].last_seen >= before && observed[0].last_seen <= after,
            "last_seen must be the receipt time, got {} (before {before}, after {after})",
            observed[0].last_seen
        );
        assert_eq!(observed[0].state, HealthState::Online);

        // And it therefore degrades on schedule instead of staying online for a day.
        let degraded = state.tracker.lock().take_transitions(after + chrono::Duration::seconds(1));
        assert_eq!(degraded.len(), 1);
        assert_ne!(degraded[0].state, HealthState::Online);
    }

    #[test]
    fn system_health_reports_counts_uptime_and_evictions() {
        let state = test_state();
        let now = Utc::now();
        state.record_event(&fact_at("/test/thing-a", now));
        state.record_event(&fact_at("/test/thing-b", now));

        let health = state.system_health(now);
        assert_eq!(health.tracked_subjects, 2);
        assert_eq!(health.online, 2);
        assert_eq!(health.stale, 0);
        assert_eq!(health.offline, 0);
        assert_eq!(health.evicted_subjects, 0);
        assert_eq!(health.state, HealthState::Online);
        assert_eq!(health.observed_events, 2);
        assert_eq!(health.evaluated_at, now);
        assert!(health.uptime_ms < 1_000);
    }

    #[test]
    fn uptime_never_goes_negative_or_overflows() {
        let now = Utc::now();
        let later = now + chrono::Duration::milliseconds(250);
        assert_eq!(uptime_ms(now, later), 250);
        assert_eq!(uptime_ms(later, now), 0);
        assert_eq!(elapsed_ms(now, later), 250);
        assert_eq!(elapsed_ms(later, now), 0);
    }

    #[test]
    fn merge_transitions_keeps_a_transition_until_it_is_published() {
        let state = test_state();
        let now = Utc::now();
        state.record_event(&fact_at("/test/thing-a", now));

        let transitions = state.tracker.lock().take_transitions(now);
        assert_eq!(transitions.len(), 1);

        // Merged but not published: still pending on the next tick, even though
        // `take_transitions` will not report it again.
        let first = state.merge_transitions(transitions);
        assert_eq!(first.len(), 1);
        assert!(state.tracker.lock().take_transitions(now).is_empty());
        let second = state.merge_transitions(Vec::new());
        assert_eq!(second.len(), 1, "an unpublished transition must be retried");

        state.mark_published(&["/test/thing-a".to_string()]);
        assert!(state.merge_transitions(Vec::new()).is_empty());
    }

    #[test]
    fn merge_transitions_is_bounded_by_the_tracked_subjects() {
        let state = test_state();
        let now = Utc::now();
        state.record_event(&fact_at("/test/thing-a", now));
        let transitions = state.tracker.lock().take_transitions(now);
        assert_eq!(state.merge_transitions(transitions).len(), 1);

        // Forgetting the subject drops its pending transition with it.
        assert!(state.tracker.lock().forget("/test/thing-a"));
        assert!(state.merge_transitions(Vec::new()).is_empty());
    }

    /// A `ThingRecord` for `path`, as `session.list_paths` would report it.
    fn mounted_record(path: &str, at: DateTime<Utc>) -> ThingRecord {
        ThingRecord {
            thing_id: ThingId::mint(),
            primary_path: Path::new(path).expect("test path is valid"),
            aliases: Vec::new(),
            schemas_emitted: Vec::new(),
            schemas_accepted: Vec::new(),
            owner: None,
            created_at: at,
            mount_timestamps: BTreeMap::new(),
        }
    }

    #[test]
    fn reconcile_forgets_a_path_that_no_longer_resolves() {
        let state = test_state();
        let now = Utc::now();
        state.record_event(&fact_at("/test/thing-a", now));
        state.record_event(&fact_at("/test/thing-b", now));
        assert_eq!(state.tracker.lock().len(), 2);

        // Only `thing-a` is still mounted.
        state.reconcile(Some(&[mounted_record("/test/thing-a", now)]), now);
        assert_eq!(state.tracker.lock().len(), 1);
        assert_eq!(
            state.tracker.lock().state_for("/test/thing-a"),
            Some(HealthState::Online)
        );
        assert_eq!(state.tracker.lock().state_for("/test/thing-b"), None);
    }

    #[test]
    fn reconcile_expires_a_subject_that_stayed_offline_too_long() {
        let state = test_state();
        let now = Utc::now();
        state.record_event(&fact_at("/test/thing-a", now));

        // Still mounted, but offline for far longer than `offline_after_ms * 24`.
        let records = [mounted_record("/test/thing-a", now)];
        let expired_at = now + chrono::Duration::milliseconds(10_000);
        state.reconcile(Some(&records), expired_at);
        assert!(
            state.tracker.lock().is_empty(),
            "an offline subject past the expiry must be forgotten"
        );
    }

    #[test]
    fn reconcile_keeps_a_mounted_online_subject() {
        let state = test_state();
        let now = Utc::now();
        state.record_event(&fact_at("/test/thing-a", now));
        let records = [mounted_record("/test/thing-a", now)];
        state.reconcile(Some(&records), now);
        assert_eq!(state.tracker.lock().len(), 1);
    }

    #[test]
    fn reconcile_without_a_bus_view_keeps_a_mounted_subject() {
        let state = test_state();
        let now = Utc::now();
        state.record_event(&fact_at("/test/thing-a", now));
        // The list of mounted paths could not be read: nothing is forgotten for being unmounted.
        state.reconcile(None, now);
        assert_eq!(state.tracker.lock().len(), 1);
    }

    #[test]
    fn export_bundle_honours_include_subjects_and_max_subjects() {
        let state = test_state();
        let now = Utc::now();
        for path in ["/test/thing-a", "/test/thing-b", "/test/thing-c"] {
            state.record_event(&fact_at(path, now));
        }

        let full = state.export_bundle(
            &DiagnosticsExportRequest {
                include_subjects: true,
                max_subjects: None,
            },
            now,
        );
        assert_eq!(full.subjects.len(), 3);
        let mut sorted: Vec<String> = full
            .subjects
            .iter()
            .map(|row| row.subject_path.clone())
            .collect();
        sorted.sort();
        assert_eq!(
            sorted,
            vec![
                "/test/thing-a".to_string(),
                "/test/thing-b".to_string(),
                "/test/thing-c".to_string()
            ]
        );

        let truncated = state.export_bundle(
            &DiagnosticsExportRequest {
                include_subjects: true,
                max_subjects: Some(2),
            },
            now,
        );
        assert_eq!(truncated.subjects.len(), 2);

        let omitted = state.export_bundle(
            &DiagnosticsExportRequest {
                include_subjects: false,
                max_subjects: None,
            },
            now,
        );
        assert!(omitted.subjects.is_empty());
        assert_eq!(omitted.adapter, ADAPTER_NAME);
        assert_eq!(omitted.adapter_version, ADAPTER_VERSION);
    }

    #[test]
    fn the_row_ceiling_is_derived_from_the_byte_cap() {
        let state = DiagnosticsState::new(
            test_config().with_max_bundle_bytes(SUBJECT_ROW_BYTES_ESTIMATE * 2),
        )
        .expect("test configuration is valid");
        state.set_ephemeral_schemas(BTreeSet::new());
        let now = Utc::now();
        for path in ["/test/thing-a", "/test/thing-b", "/test/thing-c"] {
            state.record_event(&fact_at(path, now));
        }

        let bundle = state.export_bundle(
            &DiagnosticsExportRequest {
                include_subjects: true,
                max_subjects: None,
            },
            now,
        );
        assert_eq!(
            bundle.subjects.len(),
            2,
            "the byte cap must bound the rows an export builds"
        );

        let tiny = DiagnosticsState::new(test_config().with_max_bundle_bytes(1))
            .expect("test configuration is valid");
        assert_eq!(tiny.row_ceiling(), 1, "the ceiling is never zero");
    }

    #[test]
    fn checked_export_payload_answers_with_the_gated_document() {
        let state = test_state();
        let now = Utc::now();
        state.record_event(&fact_at("/test/192.0.2.99/thing-a", now));

        let payload = checked_export_payload(
            &state,
            &DiagnosticsExportRequest {
                include_subjects: true,
                max_subjects: None,
            },
            now,
            state.config.max_bundle_bytes,
        )
        .expect("the export payload is produced");

        let wire = serde_json::to_string(&payload).expect("the payload serializes");
        assert!(
            !contains_secret_like(&wire),
            "the wire payload must pass the crate's own detector: {wire}"
        );
        assert!(!wire.contains("192.0.2.99"), "{wire}");
        assert!(wire.contains("[redacted]"), "{wire}");

        // The answered document is the gated one: re-serializing it reproduces the gated text.
        let wire_bundle = payload["bundle"].clone();
        let answered: DiagnosticsExportResponse =
            serde_json::from_value(payload).expect("the payload is a response");
        let gated = answered
            .bundle
            .to_json()
            .expect("the answered bundle serializes");
        let gated_value: Value = serde_json::from_str(&gated).expect("the gated text is JSON");
        assert_eq!(wire_bundle, gated_value);
    }

    #[tokio::test]
    async fn app_publishes_health_and_answers_export_requests() {
        let harness = TestHarness::new();
        let app = build_diagnostics_app(wide_test_config()).expect("app builds");
        harness
            .mount_app(Arc::clone(&app))
            .await
            .expect("adapter becomes ready");

        let system = harness
            .next_fact_matching(
                SYSTEM_THING_PATH,
                system_health_name(),
                Duration::from_secs(2),
            )
            .await
            .expect("initial system.health@1");
        assert_eq!(system.payload["state"], "online");

        harness
            .register_thing("/test/thing-a", vec![schemas::switch()], Vec::new())
            .expect("test thing mounts");
        harness
            .emit(
                "/test/thing-a",
                schemas::switch(),
                serde_json::json!({ "on": true }),
            )
            .expect("foreign fact is accepted");

        // A newly observed subject is published immediately, as `online`.
        let online = harness
            .next_fact_matching(
                HEALTH_THING_PATH,
                device_health_name(),
                Duration::from_secs(3),
            )
            .await
            .expect("initial device.health@1 for the new subject");
        assert_eq!(online.payload["subject_path"], "/test/thing-a");
        assert_eq!(
            online.payload["state"], "online",
            "the first observation of a subject must publish an online fact"
        );

        // And the degradation that follows is published too.
        let health = harness
            .next_fact_matching(
                HEALTH_THING_PATH,
                device_health_name(),
                Duration::from_secs(3),
            )
            .await
            .expect("device.health@1 after the subject goes stale");
        assert_eq!(health.payload["subject_path"], "/test/thing-a");
        let state = health.payload["state"].as_str().unwrap_or_default();
        assert!(
            matches!(state, "stale" | "offline"),
            "expected a degraded state, got {state}"
        );

        let response = harness
            .request(
                SYSTEM_THING_PATH,
                diagnostics_export_request_name(),
                serde_json::json!({ "include_subjects": true }),
            )
            .await
            .expect("export request is answered");
        assert!(
            matches!(response.kind, EventKind::Response { .. }),
            "expected a correlated response, got {:?}",
            response.kind
        );
        assert_eq!(response.payload["ok"], true);
        assert_eq!(response.payload["bundle"]["bundle_version"], 1);
        assert!(response.payload["bundle"]["subjects"].is_array());
        assert!(response.payload["bundle"]["redaction"].is_object());
    }

    #[tokio::test]
    async fn app_mounts_things_under_a_custom_owned_prefix() {
        let harness = TestHarness::new();
        let prefix = Path::new("/test/diagnostics").expect("test path is valid");
        let config = test_config().with_owned_prefix(prefix);
        let app = build_diagnostics_app(config).expect("app builds");
        harness.mount_app(app).await.expect("adapter becomes ready");

        let system = harness
            .next_fact_matching("/test/diagnostics", system_health_name(), Duration::from_secs(2))
            .await
            .expect("system.health@1 on the custom prefix");
        assert_eq!(system.path.as_str(), "/test/diagnostics");
    }
}

