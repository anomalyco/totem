//! `wrath-adapter-energy`: clean-room energy metering and time-of-use tariff Adapter.
//!
//! Built strictly on `wrath-adapter-sdk` (`AdapterApp`, `AdapterRuntime`, `ThingHandle`,
//! typed Request dispatch) and `wrath-core` (`Event`, `Path`, `PathGlob`, `Schema`,
//! `Route`, `Grant`) with `EgressRule::None` (zero network access).
//!
//! The Adapter is a passive observer: it subscribes to `power@1` and `energy@1` Facts
//! emitted by meters, applies an optional `energy_price@1` feed over a [`TariffSchedule`], and
//! answers `energy.summary.request@1` with `energy.summary@1`. It also emits
//! `energy.summary@1` Facts causally linked to each admitted reading, so a Flow can
//! react to energy and cost without polling.
//!
//! Taint never washes out: once any consumed reading arrived `ExternalUntrusted` or
//! `LlmDerived`, every summary Fact and every query Response carries the matching
//! monotonic provenance flags.
//!
//! Three safety rules keep the totals trustworthy:
//!
//! * **One source, one count.** A Path that emits both `power@1` and `energy@1` is
//!   counted once: the first accepted `energy@1` reading promotes it to
//!   [`SourceIntegrationMode::EnergyCounter`], and later `power@1` readings on that
//!   Path only refresh `last_watts` and `samples` for live telemetry.
//! * **Bounded instants.** A reading dated outside
//!   [`MIN_TIMESTAMP_YEAR`]`..=`[`MAX_TIMESTAMP_YEAR`] is rejected before any state
//!   changes, and the bus window ([`EnergyConfig::max_backfill_secs`],
//!   [`EnergyConfig::max_future_skew_secs`]) rejects forged timestamps before the
//!   tracker sees them.
//! * **Bounded magnitudes.** Readings above [`DEFAULT_MAX_ABS_WATTS`] watts or
//!   [`DEFAULT_MAX_DELTA_KWH`] kWh are rejected, and every computed total is checked
//!   for finiteness before it is committed.

pub mod daily;
pub mod integrator;
pub mod schemas;
pub mod tariff;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use std::io::Read;
use tokio::sync::watch;
use wrath_adapter_sdk::wrath_core::{
    AdapterContext, DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob, Provenance,
    RouteFilter, SchemaPattern, ThingId,
};
use wrath_adapter_sdk::{
    names, AdapterApp, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult, TypedSchema,
};

pub use integrator::{
    EnergyError, EnergyTracker, SourceIntegrationMode, ABSOLUTE_MAX_KWH, DEFAULT_MAX_ABS_WATTS,
    DEFAULT_MAX_BACKFILL_SECS, DEFAULT_MAX_DELTA_KWH, DEFAULT_MAX_FUTURE_SKEW_SECS,
    DEFAULT_MAX_GAP_SECS, MAX_TIMESTAMP_YEAR, MAX_TRACKED_SOURCES, MIN_TIMESTAMP_YEAR,
};
pub use daily::DailyLedger;
pub use schemas::{
    energy, energy_daily, energy_interval, energy_price, energy_summary, energy_summary_request,
    power, EnergyDaily, EnergyInterval, EnergyPrice, EnergyReading, EnergyRole, EnergySummary,
    EnergySummaryRequest, PowerReading, SourceTotals, TierTotals,
};
pub use tariff::{DayFilter, TariffRule, TariffSchedule, TariffSegment, TariffTier};

/// Default prefix owned by the Adapter when the caller does not override it.
pub const DEFAULT_OWNED_PREFIX: &str = "/energy";

/// Largest value accepted for a timestamp-window setting (100 years).
pub const MAX_SKEW_SECS: i64 = 100 * 365 * 86_400;

/// Binds a Path glob to the energy role its `power@1` and `energy@1` readings play.
///
/// When several bindings match, the most specific glob wins. A reading from a Path no
/// binding matches is **ignored by default**: the payload may only declare its own
/// role when [`EnergyConfig::allow_self_declared_roles`] is explicitly enabled, so an
/// arbitrary emitter on `/**` cannot invent a role and inject cost totals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergySourceBinding {
    pub glob: PathGlob,
    pub role: EnergyRole,
}

impl EnergySourceBinding {
    /// Parses `glob` and binds it to `role`.
    pub fn new(glob: impl AsRef<str>, role: EnergyRole) -> SdkResult<Self> {
        Ok(Self {
            glob: PathGlob::new(glob)?,
            role,
        })
    }
}

/// Configuration for the Energy & Time-of-Use Tariff Adapter.
#[derive(Debug, Clone)]
pub struct EnergyConfig {
    /// Prefix this Adapter owns and may emit on.
    pub owned_prefix: Path,
    /// Glob of meter Paths this Adapter observes for `power@1` and `energy@1`.
    pub subscribe_glob: PathGlob,
    /// Path glob to energy role bindings, matched by specificity.
    pub bindings: Vec<EnergySourceBinding>,
    /// Time-of-use tariff used to price grid energy.
    pub tariff: TariffSchedule,
    /// Follow the hub zone instead of the tariff's explicit fixed offset.
    pub zone: Option<wrath_adapter_flow::HomeZone>,
    /// Ordered trusted paths allowed to supply `energy_daily@1` rollups (earlier wins).
    /// When empty, `energy_daily@1` follows `allow_self_declared_roles` or `bindings`.
    pub daily_precedence: Vec<String>,
    /// Exact Thing publishing dated prices, independent of the meter glob.
    pub price_source: Option<Path>,
    /// Private checkpoint file, when running with persistent storage.
    pub snapshot: Option<std::path::PathBuf>,
    /// Longest interval, in seconds, that is integrated across a sample gap.
    pub max_gap_secs: i64,
    /// Whether every admitted reading also emits an `energy.summary@1` Fact.
    pub emit_on_update: bool,
    /// How far behind the bus clock, in seconds, a reading may be dated.
    ///
    /// `None` disables the check, which is what deterministic replay against
    /// historical timestamps wants.
    pub max_backfill_secs: Option<i64>,
    /// How far ahead of the bus clock, in seconds, a reading may be dated.
    ///
    /// `None` disables the check. This is what stops a forged far-future timestamp
    /// from advancing `updated_at` before it ever reaches the tracker.
    pub max_future_skew_secs: Option<i64>,
    /// Ceiling on the magnitude of one `power@1` reading, in watts.
    pub max_abs_watts: f64,
    /// Ceiling on the energy one single reading may contribute, in kWh.
    pub max_delta_kwh: f64,
    /// Whether a Path with no binding may declare its own role in its payload.
    ///
    /// Defaults to `false` (fail-closed): without a binding, the reading is ignored.
    pub allow_self_declared_roles: bool,
}

impl EnergyConfig {
    /// Creates a configuration for `tariff` with the documented defaults.
    pub fn new(tariff: TariffSchedule) -> Self {
        Self {
            owned_prefix: Path::new(DEFAULT_OWNED_PREFIX).expect("static path is valid"),
            subscribe_glob: PathGlob::any(),
            bindings: Vec::new(),
            tariff,
            zone: None,
            daily_precedence: Vec::new(),
            price_source: None,
            snapshot: None,
            max_gap_secs: DEFAULT_MAX_GAP_SECS,
            emit_on_update: true,
            max_backfill_secs: Some(DEFAULT_MAX_BACKFILL_SECS),
            max_future_skew_secs: Some(DEFAULT_MAX_FUTURE_SKEW_SECS),
            max_abs_watts: DEFAULT_MAX_ABS_WATTS,
            max_delta_kwh: DEFAULT_MAX_DELTA_KWH,
            allow_self_declared_roles: false,
        }
    }

    /// Overrides the prefix this Adapter owns.
    pub fn with_owned_prefix(mut self, prefix: impl AsRef<str>) -> SdkResult<Self> {
        self.owned_prefix = Path::new(prefix)?;
        Ok(self)
    }

    /// Overrides the glob of meter Paths this Adapter observes.
    pub fn with_subscribe_glob(mut self, glob: impl AsRef<str>) -> SdkResult<Self> {
        self.subscribe_glob = PathGlob::new(glob)?;
        Ok(self)
    }

    /// Adds a Path glob to energy role binding.
    pub fn with_binding(mut self, glob: impl AsRef<str>, role: EnergyRole) -> SdkResult<Self> {
        self.bindings.push(EnergySourceBinding::new(glob, role)?);
        Ok(self)
    }

    /// Overrides the stale-gap budget in seconds.
    pub fn with_max_gap_secs(mut self, max_gap_secs: i64) -> Self {
        self.max_gap_secs = max_gap_secs;
        self
    }

    /// Enables or disables the `energy.summary@1` Fact emitted after each reading.
    pub fn with_emit_on_update(mut self, emit_on_update: bool) -> Self {
        self.emit_on_update = emit_on_update;
        self
    }

    /// Overrides how far behind and ahead of the bus clock a reading may be dated.
    ///
    /// `None` on either side disables that half of the check, which is how a replay
    /// of historical data opts out of wall-clock enforcement.
    pub fn with_timestamp_window(
        mut self,
        max_backfill_secs: Option<i64>,
        max_future_skew_secs: Option<i64>,
    ) -> Self {
        self.max_backfill_secs = max_backfill_secs;
        self.max_future_skew_secs = max_future_skew_secs;
        self
    }

    /// Overrides the magnitude bounds applied to every admitted reading.
    pub fn with_limits(mut self, max_abs_watts: f64, max_delta_kwh: f64) -> Self {
        self.max_abs_watts = max_abs_watts;
        self.max_delta_kwh = max_delta_kwh;
        self
    }

    /// Allows unbound Paths to declare their own role in the payload (fail-open).
    pub fn with_allow_self_declared_roles(mut self, allow: bool) -> Self {
        self.allow_self_declared_roles = allow;
        self
    }

    /// Returns the Path where this Adapter mounts its summary Thing.
    pub fn summary_path(&self) -> SdkResult<Path> {
        summary_path_for(&self.owned_prefix)
    }

    /// Resolves the role for `path`, preferring the most specific binding.
    ///
    /// A payload-declared role is only consulted when
    /// [`EnergyConfig::allow_self_declared_roles`] is enabled; by default an unbound
    /// Path contributes nothing, so an arbitrary emitter cannot choose its own role.
    fn resolve_role(&self, path: &Path, payload_role: Option<EnergyRole>) -> Option<EnergyRole> {
        let bound = self
            .bindings
            .iter()
            .filter(|binding| binding.glob.matches(path))
            .max_by_key(|binding| binding.glob.specificity())
            .map(|binding| binding.role);
        if let Some(role) = bound {
            return Some(role);
        }
        if self.allow_self_declared_roles {
            payload_role
        } else {
            None
        }
    }
}

/// Thread-safe energy accumulator shared by the observer loop and Request handlers.
pub struct EnergyEngine {
    tracker: watch::Sender<Arc<EnergyTracker>>,
    config: EnergyConfig,
}

impl EnergyEngine {
    /// Builds an engine from `config`, validating the tariff, gap budget and windows.
    pub fn new(config: &EnergyConfig) -> SdkResult<Self> {
        config.tariff.validate()?;
        integrator::validate_max_gap_secs(config.max_gap_secs)?;
        integrator::validate_limits(config.max_abs_watts, config.max_delta_kwh)?;
        validate_skew("max_backfill_secs", config.max_backfill_secs)?;
        validate_skew("max_future_skew_secs", config.max_future_skew_secs)?;
        let mut tracker = EnergyTracker::new(config.tariff.clone(), config.max_gap_secs)
            .with_limits(config.max_abs_watts, config.max_delta_kwh);
        tracker.zone = config.zone;
        tracker.daily_precedence = config.daily_precedence.clone();
        let now = config.max_backfill_secs.map(|_| Utc::now());
        if let Some(path) = &config.snapshot {
            let mut bytes = Vec::new();
            match std::fs::File::open(path).and_then(|f| f.take(1_048_577).read_to_end(&mut bytes))
            {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(n) if n <= 1_048_576 && tracker.restore(config, &bytes, now).is_some() => {}
                _ => tracing::warn!("Ignoring an unreadable or incompatible energy checkpoint"),
            }
        }
        if let Some(now) = now {
            tracker.idle(now);
        }
        Ok(Self {
            tracker: watch::Sender::new(Arc::new(tracker)),
            config: config.clone(),
        })
    }

    /// Returns a snapshot of the accumulated totals.
    pub fn summary(&self, include_sources: bool) -> EnergySummary {
        let snapshot = self.tracker.borrow().clone();
        snapshot.summary(include_sources)
    }

    /// Number of sources currently tracked.
    pub fn tracked_source_count(&self) -> usize {
        self.tracker.borrow().tracked_source_count()
    }

    /// Returns `true` once any consumed reading was tainted by external input.
    pub fn tainted_by_external(&self) -> bool {
        self.tracker.borrow().tainted_by_external()
    }

    /// Returns `true` once any consumed reading was produced by a language model.
    pub fn llm_derived(&self) -> bool {
        self.tracker.borrow().llm_derived()
    }

    /// Returns `true` when each admitted reading also emits a summary Fact.
    pub fn emit_on_update(&self) -> bool {
        self.config.emit_on_update
    }

    /// Folds an incoming Event's provenance into the monotonic taint flags.
    pub fn note_provenance(&self, provenance: &Provenance) {
        if provenance.tainted_by_external || provenance.llm_derived {
            self.tracker
                .send_modify(|state| Arc::make_mut(state).note_provenance(provenance));
        }
    }

    /// Admits a `power@1` reading, returning the role it was attributed to.
    ///
    /// Returns `Ok(None)` when neither a binding nor (if enabled) the payload names a
    /// role, in which case the reading is deliberately not counted. A timestamp outside
    /// the configured bus window is rejected before the tracker is touched.
    pub fn ingest_power(
        &self,
        path: &Path,
        reading: &PowerReading,
        timestamp: DateTime<Utc>,
    ) -> Result<Option<EnergyRole>, EnergyError> {
        self.check_bus_timestamp(timestamp)?;
        let Some(role) = self.config.resolve_role(path, reading.role) else {
            return Ok(None);
        };
        let mut result = Ok(());
        self.tracker.send_modify(|state| {
            result =
                Arc::make_mut(state).ingest_power(path.as_str(), role, timestamp, reading.watts);
        });
        result.map(|_| Some(role))
    }

    /// Admits an `energy@1` reading, returning the role it was attributed to.
    pub fn ingest_energy(
        &self,
        path: &Path,
        reading: &EnergyReading,
        timestamp: DateTime<Utc>,
    ) -> Result<Option<EnergyRole>, EnergyError> {
        self.check_bus_timestamp(timestamp)?;
        let Some(role) = self.config.resolve_role(path, reading.role) else {
            return Ok(None);
        };
        let mut result = Ok(());
        self.tracker.send_modify(|state| {
            result = Arc::make_mut(state).ingest_energy(
                path.as_str(),
                role,
                timestamp,
                reading.kwh,
                reading.cumulative,
            );
        });
        result.map(|_| Some(role))
    }

    fn observe(&self, event: &Event) -> SdkResult<bool> {
        let path = &event.path;
        if event.schema == energy_price() {
            if self.config.price_source.as_ref() != Some(path) {
                return Ok(false);
            }
            let price = serde_json::from_value(event.payload.clone())?;
            return Ok(self.tracker.send_if_modified(|state| {
                let tracker = Arc::make_mut(state);
                if !tracker.accept_price(price) {
                    return false;
                }
                tracker.note_provenance(&event.provenance());
                true
            }));
        }
        if event.schema == energy_daily() {
            let allowed = if !self.config.daily_precedence.is_empty() {
                self.config.daily_precedence.iter().any(|p| p == path.as_str())
            } else {
                self.config.allow_self_declared_roles
                    || self.config.resolve_role(path, None).is_some()
            };
            if !allowed {
                return Ok(false);
            }
            let row: EnergyDaily = serde_json::from_value(event.payload.clone())?;
            let now = Utc::now();
            let mut outcome = Ok(false);
            let modified = self.tracker.send_if_modified(|state| {
                let tracker = Arc::make_mut(state);
                match tracker.ingest_daily(path.as_str(), row.clone(), now) {
                    Ok(true) => {
                        tracker.note_provenance(&event.provenance());
                        outcome = Ok(true);
                        true
                    }
                    Ok(false) => {
                        outcome = Ok(false);
                        false
                    }
                    Err(err) => {
                        outcome = Err(err);
                        false
                    }
                }
            });
            return outcome
                .map(|changed| changed && modified)
                .map_err(|err| SdkError::handler("invalid_energy_reading", err.to_string()));
        }
        let result = if event.schema == power() {
            let reading: PowerReading = serde_json::from_value(event.payload.clone())?;
            self.note_provenance(&event.provenance());
            self.ingest_power(path, &reading, reading.timestamp.unwrap_or(event.timestamp))
        } else {
            let reading: EnergyReading = serde_json::from_value(event.payload.clone())?;
            self.note_provenance(&event.provenance());
            self.ingest_energy(path, &reading, reading.timestamp.unwrap_or(event.timestamp))
        };
        result
            .map(|role| role.is_some())
            .map_err(|err| SdkError::handler("invalid_energy_reading", err.to_string()))
    }

    /// Rejects a reading dated too far behind or ahead of the bus clock.
    ///
    /// This runs before the tracker sees the reading, so a forged far-future timestamp
    /// can neither poison `updated_at` nor create a tracked source.
    fn check_bus_timestamp(&self, timestamp: DateTime<Utc>) -> Result<(), EnergyError> {
        if self.config.max_backfill_secs.is_none() && self.config.max_future_skew_secs.is_none() {
            return Ok(());
        }
        let now = Utc::now();
        if let Some(max_backfill) = self.config.max_backfill_secs {
            let earliest = now
                .checked_sub_signed(Duration::seconds(max_backfill))
                .unwrap_or(DateTime::<Utc>::MIN_UTC);
            if timestamp < earliest {
                return Err(EnergyError::TimestampSkew { timestamp });
            }
        }
        if let Some(max_future) = self.config.max_future_skew_secs {
            let latest = now
                .checked_add_signed(Duration::seconds(max_future))
                .unwrap_or(DateTime::<Utc>::MAX_UTC);
            if timestamp > latest {
                return Err(EnergyError::TimestampSkew { timestamp });
            }
        }
        Ok(())
    }
}

/// Validates a configured timestamp window bound.
fn validate_skew(name: &str, value: Option<i64>) -> SdkResult<()> {
    let Some(secs) = value else {
        return Ok(());
    };
    if !(0..=MAX_SKEW_SECS).contains(&secs) {
        return Err(SdkError::handler(
            "invalid_energy_config",
            format!("{name} must be within 0..={MAX_SKEW_SECS} seconds"),
        ));
    }
    Ok(())
}

/// Runnable Energy & Time-of-Use Tariff Adapter.
pub struct EnergyAdapter {
    app: Arc<AdapterApp>,
    engine: Arc<EnergyEngine>,
}

impl EnergyAdapter {
    /// Builds the Adapter and its shared engine from `config`.
    pub fn new(config: EnergyConfig) -> SdkResult<Self> {
        let (app, engine) = build_energy_app(config)?;
        Ok(Self { app, engine })
    }

    /// Returns the runnable [`AdapterApp`] for a `Supervisor` or `TestHarness`.
    pub fn app(&self) -> Arc<AdapterApp> {
        Arc::clone(&self.app)
    }

    /// Returns the shared [`EnergyEngine`] for read-only inspection.
    pub fn engine(&self) -> Arc<EnergyEngine> {
        Arc::clone(&self.engine)
    }

    /// Returns a snapshot of the accumulated totals.
    pub fn summary(&self, include_sources: bool) -> EnergySummary {
        self.engine.summary(include_sources)
    }
}

/// Builds the runnable Adapter and returns it together with its shared engine.
pub fn build_energy_app(config: EnergyConfig) -> SdkResult<(Arc<AdapterApp>, Arc<EnergyEngine>)> {
    let engine = Arc::new(EnergyEngine::new(&config)?);
    let summary_path = config.summary_path()?;
    let summary_path_str = summary_path.as_str().to_string();
    let owned_prefix = config.owned_prefix.as_str().to_string();
    let subscribe_glob = &config.subscribe_glob;

    let request_engine = Arc::clone(&engine);
    let request_path = summary_path_str.clone();
    let run_engine = Arc::clone(&engine);
    let run_summary_path = summary_path;

    let mut app = AdapterApp::builder("energy", &owned_prefix)?
        .version(env!("CARGO_PKG_VERSION"))
        .egress_none();
    if let Some(path) = &config.price_source {
        app = app.allow_receive(path.as_str(), SchemaPattern::Exact(energy_price()))?;
    }
    let app = app
        .register_schema(names::name_schema())
        .register_schema(EnergyPrice::schema_descriptor())
        .register_schema(PowerReading::schema_descriptor())
        .register_schema(EnergyReading::schema_descriptor())
        .emit_typed_schema::<EnergySummary>()
        .bidirectional_typed_schema::<EnergySummaryRequest>()
        .allow_receive(
            subscribe_glob.as_str(),
            SchemaPattern::Exact(schemas::power()),
        )?
        .allow_receive(
            subscribe_glob.as_str(),
            SchemaPattern::Exact(schemas::energy()),
        )?
        .allow_receive(
            subscribe_glob.as_str(),
            SchemaPattern::Exact(schemas::energy_daily()),
        )?
        .mount_thing(
            &summary_path_str,
            vec![schemas::energy_summary(), names::name()],
            vec![schemas::energy_summary_request()],
        )?
        .on_request_typed::<EnergySummaryRequest, _, _>(&request_path, move |req, request| {
            let engine = Arc::clone(&request_engine);
            async move { respond_summary(&req, engine.as_ref(), &request) }
        })?
        .on_run(move |rt| {
            let engine = Arc::clone(&run_engine);
            let summary_path = run_summary_path.clone();
            async move { run_ingest_loop(rt, engine, summary_path).await }
        })
        .build()?;

    Ok((Arc::new(app), engine))
}

/// Builds the summary Path below `prefix`.
fn summary_path_for(prefix: &Path) -> SdkResult<Path> {
    let raw = if prefix.as_str() == "/" {
        "/summary".to_string()
    } else {
        format!("{}/summary", prefix.as_str())
    };
    Ok(Path::new(raw)?)
}

/// Where an emitted summary Fact is published.
struct SummaryTarget {
    thing_id: ThingId,
    path: Path,
}

/// Answers `energy.summary.request@1` with a correlated `energy.summary@1` Response.
///
/// The Response is emitted directly so it can carry the tracker's accumulated taint,
/// which a generic handler response would drop.
fn respond_summary(
    req: &RequestContext,
    engine: &EnergyEngine,
    request: &EnergySummaryRequest,
) -> SdkResult<HandlerResponse> {
    let summary = engine.summary(request.include_sources());
    let payload = serde_json::to_value(&summary)?;
    let ctx = req.runtime.ctx();
    let origin = ctx.manifest().principal_kind.origin();
    let mut response = Event::response_to(
        &req.event,
        schemas::energy_summary(),
        payload,
        ctx.principal().clone(),
        origin,
    );
    response.inherit_taint(&merge_taint(response.provenance(), engine));
    ctx.emit(response)?;
    Ok(HandlerResponse::already_responded())
}

/// Emits an `energy.summary@1` Fact caused by `parent`, taint merged monotonically.
fn emit_summary_fact(
    ctx: &AdapterContext,
    engine: &EnergyEngine,
    target: &SummaryTarget,
    parent: Option<&Event>,
) {
    let summary = engine.summary(true);
    let payload = match serde_json::to_value(&summary) {
        Ok(payload) => payload,
        Err(err) => {
            tracing::warn!(error = %err, "failed to serialize energy summary");
            return;
        }
    };
    let origin = ctx.manifest().principal_kind.origin();
    let mut fact = match parent {
        Some(event) => Event::derived_from(
            event,
            target.thing_id,
            target.path.clone(),
            schemas::energy_summary(),
            payload,
            EventKind::Fact,
            ctx.principal().clone(),
            origin,
        ),
        None => Event::fact(
            target.thing_id,
            target.path.clone(),
            schemas::energy_summary(),
            payload,
            ctx.principal().clone(),
            origin,
        ),
    };
    fact.inherit_taint(&merge_taint(fact.provenance(), engine));
    if let Err(err) = ctx.emit(fact) {
        tracing::warn!(error = %err, "Could not publish the energy summary");
    }
}

/// Merges the tracker's monotonic taint flags into `provenance`.
fn merge_taint(mut provenance: Provenance, engine: &EnergyEngine) -> Provenance {
    provenance.tainted_by_external |= engine.tainted_by_external();
    provenance.llm_derived |= engine.llm_derived();
    provenance
}

/// A same-directory rename commits all totals and their meter baselines together.
fn write_checkpoint(
    snapshot: &EnergyTracker,
    config: &EnergyConfig,
    path: &std::path::Path,
) -> std::io::Result<()> {
    let dir = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, &snapshot.checkpoint(config))?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// The SDK may cancel a runner as soon as shutdown is signalled. Keep the
/// dirty receiver with the runner so cancellation also commits the last sample.
struct Checkpoint<'a> {
    config: &'a EnergyConfig,
    changes: watch::Receiver<Arc<EnergyTracker>>,
}

impl Checkpoint<'_> {
    fn pending(&mut self) -> Option<(Arc<EnergyTracker>, std::path::PathBuf)> {
        let path = self.config.snapshot.as_ref()?;
        self.changes.has_changed().ok()?.then(|| (self.changes.borrow_and_update().clone(), path.clone()))
    }

    async fn save(&mut self) {
        if let Some((snapshot, path)) = self.pending() {
            let config = self.config.clone();
            if !matches!(tokio::task::spawn_blocking(move || write_checkpoint(&snapshot, &config, &path)).await, Ok(Ok(()))) {
                tracing::warn!("Could not save the energy checkpoint");
                self.changes.mark_changed();
            }
        }
    }
}

impl Drop for Checkpoint<'_> {
    fn drop(&mut self) {
        if let Some((snapshot, path)) = self.pending() {
            if let Err(error) = write_checkpoint(&snapshot, self.config, &path) {
                tracing::warn!(%error, "Could not save the final energy checkpoint");
            }
        }
    }
}

/// Observer loop: integrate every `power@1` and `energy@1` Fact from a bound meter.
async fn run_ingest_loop(
    rt: AdapterRuntime,
    engine: Arc<EnergyEngine>,
    summary_path: Path,
) -> SdkResult<()> {
    let ctx = rt.ctx().clone();
    let Some(summary_thing) = rt.thing(summary_path.as_str()) else {
        return Err(SdkError::Protocol(format!(
            "energy summary thing '{summary_path}' is not mounted"
        )));
    };
    names::publish(&summary_thing, "Energy")?;
    let target = SummaryTarget {
        thing_id: summary_thing.id(),
        path: summary_path,
    };

    let subscribe_glob = engine.config.subscribe_glob.clone();
    let power_sub = ctx.subscribe_observer(
        RouteFilter::new(
            GrantTarget::PathGlob(subscribe_glob.clone()),
            SchemaPattern::Exact(schemas::power()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 256 },
    );
    let energy_sub = ctx.subscribe_observer(
        RouteFilter::new(
            GrantTarget::PathGlob(subscribe_glob.clone()),
            SchemaPattern::Exact(schemas::energy()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 256 },
    );
    let daily_sub = ctx.subscribe_observer(
        RouteFilter::new(
            GrantTarget::PathGlob(subscribe_glob),
            SchemaPattern::Exact(schemas::energy_daily()),
        )
        .with_retained(true),
        DeliveryClass::Latest { capacity: 128 },
    );

    let price_sub = engine.config.price_source.as_ref().map(|path| {
        ctx.subscribe_observer(
            RouteFilter::new(
                GrantTarget::ExactPath(path.clone()),
                SchemaPattern::Exact(energy_price()),
            ),
            DeliveryClass::Latest {
                capacity: integrator::MAX_PRICES,
            },
        )
    });
    let mut checkpoint = Checkpoint { config: &engine.config, changes: engine.tracker.subscribe() };
    // Align the checks to the minute so the idle rollover falls on midnight.
    let period = std::time::Duration::from_secs(30);
    let elapsed = engine
        .config
        .max_backfill_secs
        .map_or(0, |_| Utc::now().timestamp_millis().rem_euclid(30_000));
    let first =
        tokio::time::Instant::now() + period - std::time::Duration::from_millis(elapsed as u64);
    let mut timer = tokio::time::interval_at(first, period);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut shutdown = rt.shutdown();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let delivery = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() { break; }
                continue;
            }
            _ = timer.tick() => {
                if engine.config.max_backfill_secs.is_some() {
                    let now = Utc::now();
                    if engine.tracker.send_if_modified(|state| Arc::make_mut(state).idle(now)) && engine.emit_on_update() {
                        emit_summary_fact(&ctx, &engine, &target, None);
                    }
                }
                checkpoint.save().await;
                continue;
            }
            price = async { price_sub.as_ref()?.recv().await }, if price_sub.is_some() => price,
            power = power_sub.recv() => power,
            counter = energy_sub.recv() => counter,
            daily = daily_sub.recv() => daily,
        };
        let Some(delivery) = delivery else {
            break;
        };
        let event = &delivery.event;
        if event.kind == EventKind::Fact {
            match engine.observe(event) {
                Ok(true) if engine.emit_on_update() => {
                    emit_summary_fact(&ctx, &engine, &target, Some(event))
                }
                Err(err) => {
                    tracing::warn!(path = %event.path, error = %err, "Skipped an energy reading")
                }
                _ => {}
            }
        }
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
    }
    checkpoint.save().await;
    Ok(())
}
