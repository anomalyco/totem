//! `totem-adapter-clock`: Removable built-in Clock Adapter for Totem.
//!
//! Emits `clock.tick@1` events on configurable wall-clock intervals and supports
//! a deterministic manual tick driver for tests and replay workflows.
//!
//! Strictly consumes only the public `totem-core` adapter API (`Adapter`,
//! `AdapterContext`, `AdapterManifest`). Shows that push or pull is hidden: scheduled
//! pollers subscribe to `clock.tick@1` and emit standard inbound fact events,
//! keeping push and pull sources indistinguishable to downstream Flows.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use parking_lot::Mutex as SyncMutex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use totem_adapter_sdk::totem_core::{
    monotonic_utc_now, Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EgressRule,
    Event, EventId, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass, ThingId,
};

/// Canonical versioned schema name emitted by [`ClockAdapter`].
pub const CLOCK_TICK_SCHEMA: &str = "clock.tick@1";

/// Returns the parsed [`SchemaName`] for `clock.tick@1`.
pub fn clock_tick_schema_name() -> SchemaName {
    SchemaName::parse(CLOCK_TICK_SCHEMA).expect("static clock.tick@1 schema is valid")
}

/// Returns the registered [`Schema`] descriptor for `clock.tick@1`.
pub fn clock_tick_schema() -> Schema {
    Schema::new(
        clock_tick_schema_name(),
        json!({
            "type": "object",
            "required": ["schedule", "interval_ms", "sequence", "emitted_at"],
            "properties": {
                "schedule": { "type": "string" },
                "interval_ms": { "type": "integer", "minimum": 0 },
                "sequence": { "type": "integer", "minimum": 1 },
                "emitted_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description("Periodic or manually driven clock tick fact event")
}

/// JSON payload carried by `clock.tick@1` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockTickPayload {
    /// Schedule name mounted under the clock adapter's owned prefix.
    pub schedule: String,
    /// Configured interval in milliseconds (`0` for manual-only schedules).
    pub interval_ms: u64,
    /// Strictly increasing per-schedule tick sequence number starting at 1.
    pub sequence: u64,
    /// Monotonic UTC timestamp when the tick fired.
    pub emitted_at: DateTime<Utc>,
}

/// Definition of a single named clock tick schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickSchedule {
    /// Path segment identifying this schedule under the clock prefix (e.g. `"every-1s"`).
    pub name: String,
    /// Optional automatic wall-clock interval (must be `>= 1` ms when `Some`).
    /// `None` creates a manual-only schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<u64>,
    /// If `true`, emit an initial tick immediately when the adapter starts.
    #[serde(default)]
    pub emit_on_start: bool,
}

impl TickSchedule {
    /// Creates an automatic interval schedule. Rejects zero-duration intervals.
    pub fn every(name: impl Into<String>, interval: Duration) -> Result<Self, CoreError> {
        let name = validate_schedule_name(name.into())?;
        let ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
        if ms == 0 {
            return Err(CoreError::Adapter(format!(
                "clock schedule '{name}' interval_ms must be >= 1"
            )));
        }
        Ok(Self {
            name,
            interval_ms: Some(ms),
            emit_on_start: false,
        })
    }

    /// Creates a manual-only schedule driven exclusively through [`ClockDriver`].
    pub fn manual(name: impl Into<String>) -> Result<Self, CoreError> {
        let name = validate_schedule_name(name.into())?;
        Ok(Self {
            name,
            interval_ms: None,
            emit_on_start: false,
        })
    }

    /// Configures whether the schedule emits a tick immediately upon adapter startup.
    pub fn with_emit_on_start(mut self, emit_on_start: bool) -> Self {
        self.emit_on_start = emit_on_start;
        self
    }

    /// Returns the configured interval as a [`Duration`], if automatic.
    pub fn interval(&self) -> Option<Duration> {
        self.interval_ms.map(Duration::from_millis)
    }

    /// Resolves this schedule's full Totem [`Path`] under `owned_prefix`.
    pub fn path_under(&self, owned_prefix: &Path) -> Result<Path, CoreError> {
        if owned_prefix.as_str() == "/" {
            Path::new(format!("/{}", self.name))
        } else {
            Path::new(format!("{}/{}", owned_prefix.as_str(), self.name))
        }
    }
}

fn validate_schedule_name(name: String) -> Result<String, CoreError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(CoreError::InvalidPath {
            path: name,
            reason: "schedule name must be a valid single path segment".to_string(),
        });
    }
    Ok(name)
}

/// Configuration for [`ClockAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockConfig {
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub schedules: Vec<TickSchedule>,
}

impl ClockConfig {
    /// Creates a default configuration rooted at `/adapters/clock`.
    pub fn new(schedules: Vec<TickSchedule>) -> Self {
        Self {
            principal: PrincipalId::new("/adapters/clock")
                .expect("static clock principal is valid"),
            owned_prefix: Path::new("/adapters/clock").expect("static clock prefix is valid"),
            schedules,
        }
    }

    /// Overrides the adapter's principal and owned prefix.
    pub fn with_prefix(mut self, principal: PrincipalId, owned_prefix: Path) -> Self {
        self.principal = principal;
        self.owned_prefix = owned_prefix;
        self
    }
}

enum TickCommand {
    /// Emitted by an internal interval task.
    Auto { schedule: String },
    /// Triggered deterministically via [`ClockDriver`].
    Manual {
        schedule: String,
        reply: oneshot::Sender<Result<EventId, CoreError>>,
    },
    /// Triggers all registered schedules in deterministic alphabetical order.
    ManualAll {
        reply: oneshot::Sender<Result<Vec<EventId>, CoreError>>,
    },
}

/// Most ticks waiting for the clock at once. Past it a tick is not queued: a manual tick is
/// refused with [`QUEUE_FULL`], and a timed tick is skipped with a warning in the log.
pub const CLOCK_QUEUE_CAPACITY: usize = 64;

/// Why a manual tick was refused when the queue was full.
pub const QUEUE_FULL: &str =
    "The clock has too many ticks waiting, so this one was not sent. Try again in a moment";

fn queue_refusal(err: &mpsc::error::TrySendError<TickCommand>) -> CoreError {
    match err {
        mpsc::error::TrySendError::Full(_) => CoreError::Adapter(QUEUE_FULL.to_string()),
        mpsc::error::TrySendError::Closed(_) => {
            CoreError::Adapter("clock adapter is not running".to_string())
        }
    }
}

/// Deterministic manual tick handle paired with a [`ClockAdapter`].
///
/// Allows tests and deterministic simulators to fire `clock.tick@1` events on
/// demand and await their emission onto the bus.
#[derive(Clone)]
pub struct ClockDriver {
    cmd_tx: mpsc::Sender<TickCommand>,
    ready_rx: watch::Receiver<bool>,
}

impl ClockDriver {
    /// Waits until the [`ClockAdapter`] has registered its schema and schedule Things.
    pub async fn wait_ready(&self) -> Result<(), CoreError> {
        let mut rx = self.ready_rx.clone();
        loop {
            if *rx.borrow() {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                return Err(CoreError::Adapter(
                    "clock adapter shut down before becoming ready".to_string(),
                ));
            }
        }
    }

    /// Deterministically fires a single `clock.tick@1` event for `schedule` and
    /// returns the emitted [`EventId`].
    pub async fn tick(&self, schedule: impl Into<String>) -> Result<EventId, CoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .try_send(TickCommand::Manual {
                schedule: schedule.into(),
                reply: reply_tx,
            })
            .map_err(|err| queue_refusal(&err))?;
        reply_rx
            .await
            .map_err(|_| CoreError::Adapter("clock adapter dropped tick reply".to_string()))?
    }

    /// Deterministically fires a `clock.tick@1` event for every configured schedule
    /// in sorted schedule-name order.
    pub async fn tick_all(&self) -> Result<Vec<EventId>, CoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .try_send(TickCommand::ManualAll { reply: reply_tx })
            .map_err(|err| queue_refusal(&err))?;
        reply_rx
            .await
            .map_err(|_| CoreError::Adapter("clock adapter dropped tick_all reply".to_string()))?
    }
}

struct RegisteredSchedule {
    spec: TickSchedule,
    thing_id: ThingId,
    path: Path,
}

/// Removable built-in Clock Adapter emitting `clock.tick@1` events.
///
/// Cleanly restartable: `run` borrows the command receiver via an async lock rather
/// than consuming it permanently, and preserves monotonic per-schedule sequence numbers
/// across restarts.
pub struct ClockAdapter {
    manifest: AdapterManifest,
    config: ClockConfig,
    cmd_tx: mpsc::Sender<TickCommand>,
    cmd_rx: AsyncMutex<mpsc::Receiver<TickCommand>>,
    sequences: SyncMutex<BTreeMap<String, u64>>,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl ClockAdapter {
    /// Builds a new [`ClockAdapter`] along with its deterministic [`ClockDriver`].
    ///
    /// Rejects duplicate/invalid schedule names and `interval_ms: Some(0)`.
    pub fn new(config: ClockConfig) -> Result<(Self, ClockDriver), CoreError> {
        let mut seen = BTreeMap::new();
        for sched in &config.schedules {
            let _ = validate_schedule_name(sched.name.clone())?;
            if sched.interval_ms == Some(0) {
                return Err(CoreError::Adapter(format!(
                    "clock schedule '{}' interval_ms must be >= 1 (got 0)",
                    sched.name
                )));
            }
            let path = sched.path_under(&config.owned_prefix)?;
            if seen.insert(sched.name.clone(), path).is_some() {
                return Err(CoreError::Adapter(format!(
                    "duplicate clock schedule name '{}'",
                    sched.name
                )));
            }
        }

        let manifest = Self::build_manifest(&config)?;
        let (cmd_tx, cmd_rx) = mpsc::channel(CLOCK_QUEUE_CAPACITY);
        let (ready_tx, ready_rx) = watch::channel(false);

        let driver = ClockDriver {
            cmd_tx: cmd_tx.clone(),
            ready_rx: ready_rx.clone(),
        };

        let adapter = Self {
            manifest,
            config,
            cmd_tx,
            cmd_rx: AsyncMutex::new(cmd_rx),
            sequences: SyncMutex::new(BTreeMap::new()),
            ready_tx,
            ready_rx,
        };

        Ok((adapter, driver))
    }

    /// Returns a cloned [`ClockDriver`] bound to this adapter.
    pub fn driver(&self) -> ClockDriver {
        ClockDriver {
            cmd_tx: self.cmd_tx.clone(),
            ready_rx: self.ready_rx.clone(),
        }
    }

    /// Returns the declarative [`AdapterManifest`] built for `config`.
    pub fn build_manifest(config: &ClockConfig) -> Result<AdapterManifest, CoreError> {
        let glob = if config.owned_prefix.as_str() == "/" {
            PathGlob::any()
        } else {
            PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))?
        };
        let bus_path = Path::new("/system/bus").expect("static bus path valid");
        let tick_schema = clock_tick_schema_name();
        let health_schema = SchemaName::adapter_health();

        Ok(AdapterManifest {
            name: "totem-adapter-clock".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted: vec![tick_schema.clone(), health_schema.clone()],
            schemas_accepted: Vec::new(),
            bus_grants: vec![
                Grant::new(
                    config.principal.clone(),
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(bus_path),
                    SchemaPattern::Exact(tick_schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    config.principal.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(glob.clone()),
                    SchemaPattern::Exact(tick_schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    config.principal.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(glob),
                    SchemaPattern::Exact(health_schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        })
    }

    fn emit_tick(
        &self,
        ctx: &AdapterContext,
        sched: &RegisteredSchedule,
    ) -> Result<EventId, CoreError> {
        let sequence = {
            let mut seqs = self.sequences.lock();
            let entry = seqs.entry(sched.spec.name.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        let payload = ClockTickPayload {
            schedule: sched.spec.name.clone(),
            interval_ms: sched.spec.interval_ms.unwrap_or(0),
            sequence,
            emitted_at: monotonic_utc_now(),
        };
        let payload_value = serde_json::to_value(&payload)
            .map_err(|e| CoreError::Adapter(format!("failed to serialize clock tick: {e}")))?;

        let event = Event::fact(
            sched.thing_id,
            sched.path.clone(),
            clock_tick_schema_name(),
            payload_value,
            ctx.principal().clone(),
            Origin::Adapter,
        );
        ctx.emit(event)
    }

    fn register_or_resolve_thing(
        ctx: &AdapterContext,
        path: &Path,
        schemas_emitted: Vec<SchemaName>,
    ) -> Result<ThingId, CoreError> {
        match ctx.register_thing(path.clone(), schemas_emitted, Vec::new()) {
            Ok(tid) => Ok(tid),
            Err(CoreError::PathAlreadyMounted(_)) => {
                let tok = ctx.mint_stream_token(
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    30,
                )?;
                let session = ctx.open_session(&tok)?;
                session
                    .resolve_path(path)
                    .ok_or_else(|| CoreError::PathNotFound(path.to_string()))
            }
            Err(err) => Err(err),
        }
    }
}

#[async_trait]
impl Adapter for ClockAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Guard against concurrent runs while remaining cleanly restartable after exit.
        let mut cmd_rx = self
            .cmd_rx
            .try_lock()
            .map_err(|_| CoreError::Adapter("clock adapter is already running".to_string()))?;

        // Drain any stale queued auto ticks left over from an earlier run.
        while let Ok(cmd) = cmd_rx.try_recv() {
            if let TickCommand::Manual { reply, .. } = cmd {
                let _ = reply.send(Err(CoreError::Adapter(
                    "clock adapter restarted before tick was processed".to_string(),
                )));
            } else if let TickCommand::ManualAll { reply } = cmd {
                let _ = reply.send(Err(CoreError::Adapter(
                    "clock adapter restarted before tick_all was processed".to_string(),
                )));
            }
        }

        ctx.register_schema(clock_tick_schema())?;

        let mut schedules = BTreeMap::new();
        for spec in &self.config.schedules {
            let path = spec.path_under(&self.config.owned_prefix)?;
            let thing_id =
                Self::register_or_resolve_thing(&ctx, &path, vec![clock_tick_schema_name()])?;
            schedules.insert(
                spec.name.clone(),
                RegisteredSchedule {
                    spec: spec.clone(),
                    thing_id,
                    path,
                },
            );
        }

        // Emit optional startup ticks before spawning periodic timers.
        for sched in schedules.values() {
            if sched.spec.emit_on_start {
                if let Err(err) = self.emit_tick(&ctx, sched) {
                    tracing::warn!(
                        schedule = %sched.spec.name,
                        error = %err,
                        "failed to emit startup clock tick"
                    );
                }
            }
        }

        // Spawn lightweight interval drivers that forward auto-tick commands into the main loop.
        let mut timer_tasks = Vec::new();
        for sched in schedules.values() {
            if let Some(interval_dur) = sched.spec.interval() {
                let tx = self.cmd_tx.clone();
                let name = sched.spec.name.clone();
                let mut task_shutdown = shutdown.clone();
                let handle = tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(interval_dur);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    // Consume the immediate first tick so interval schedules wait one full period.
                    ticker.tick().await;
                    loop {
                        tokio::select! {
                            _ = task_shutdown.changed() => {
                                if *task_shutdown.borrow() {
                                    break;
                                }
                            }
                            _ = ticker.tick() => {
                                match tx.try_send(TickCommand::Auto { schedule: name.clone() }) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        tracing::warn!(
                                            "The clock fell behind, so the {name} tick was skipped. Timed routines on it run at its next tick"
                                        );
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                                }
                            }
                        }
                    }
                });
                timer_tasks.push(handle);
            }
        }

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
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    match cmd {
                        TickCommand::Auto { schedule } => {
                            if let Some(sched) = schedules.get(&schedule) {
                                if let Err(err) = self.emit_tick(&ctx, sched) {
                                    tracing::warn!(
                                        schedule = %schedule,
                                        error = %err,
                                        "failed to emit automatic clock tick"
                                    );
                                }
                            }
                        }
                        TickCommand::Manual { schedule, reply } => {
                            let res = match schedules.get(&schedule) {
                                Some(sched) => self.emit_tick(&ctx, sched),
                                None => Err(CoreError::PathNotFound(format!(
                                    "clock schedule '{schedule}' not registered"
                                ))),
                            };
                            let _ = reply.send(res);
                        }
                        TickCommand::ManualAll { reply } => {
                            let mut ids = Vec::with_capacity(schedules.len());
                            let mut err_out = None;
                            for sched in schedules.values() {
                                match self.emit_tick(&ctx, sched) {
                                    Ok(id) => ids.push(id),
                                    Err(err) => {
                                        err_out = Some(err);
                                        break;
                                    }
                                }
                            }
                            let _ = reply.send(match err_out {
                                Some(err) => Err(err),
                                None => Ok(ids),
                            });
                        }
                    }
                }
            }
        }

        for handle in timer_tasks {
            handle.abort();
        }
        let _ = self.ready_tx.send(false);

        Ok(())
    }
}

/// Convenience helper for creating a [`ClockAdapter`] and its [`ClockDriver`].
pub fn build_clock_adapter(
    config: ClockConfig,
) -> Result<(Arc<ClockAdapter>, ClockDriver), CoreError> {
    let (adapter, driver) = ClockAdapter::new(config)?;
    Ok((Arc::new(adapter), driver))
}
