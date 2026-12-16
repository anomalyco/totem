//! `wrath-adapter-presence`: clean-room Multi-Source Presence & Zone Fusion Adapter.
//!
//! Fuses weighted GPS geofence signals (including HMAC-signed webhook pushes), Wi-Fi
//! association and BLE room occupancy into a retained `presence@1` Fact per tracked
//! person, plus a house-level `presence.house@1` / `occupancy@1` aggregate.
//!
//! Design highlights:
//! - Exponential staleness decay with per-source half-lives and a hard max age (capped at
//!   24 hours, so timestamp arithmetic can never overflow).
//! - Enter/leave hysteresis plus an away-confirmation dwell timer, so one GPS bounce or
//!   a sleeping phone never flips a person from home to away or into another zone.
//! - `clock.tick@1` driven re-evaluation through the SDK's `run_clock_poller`. The evaluation
//!   clock is monotonic: a backward tick or a rewound adapter clock can never resurrect an
//!   expired reading. Untrusted `observed_at` values are never used as "now".
//! - Provenance is never laundered: every emitted Fact is causally derived from the
//!   least-trusted trigger behind the fused state, so `wrath-core`'s monotonic taint
//!   survives ticks, and a `Manual` override is only accepted from a Human principal.
//! - Bounded state: at most [`fusion::MAX_TRACKED_PEOPLE`] people and
//!   [`fusion::MAX_SOURCES_PER_PERSON`] sources each; webhook bodies capped at 16 KiB, with a
//!   bounded replay cache, per-person secrets, concurrency and time limits.
//! - All untrusted input is validated before it touches the fusion engine; unknown person
//!   slugs are rejected and never mount new Things.

pub mod fusion;
pub mod geo;
pub mod schemas;
pub mod webhook;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::sync::watch;
use wrath_adapter_sdk::{
    run_clock_poller, AdapterApp, AdapterRuntime, HandlerResponse, OccupancyState, RequestContext,
    SdkError, SdkResult, ThingHandle, TypedSchema,
};
use wrath_adapter_sdk::wrath_core::{EgressRule, Event, Origin, Path, PathGlob, PrincipalKind};

pub use fusion::{
    origin_rank, FusionConfig, FusionConfigError, FusionEngine, FusionProvenance, FusionUpdate,
    HouseSnapshot, IngestRejection, MAX_AWAY_CONFIRM_DURATION, MAX_FUTURE_OBSERVED_AT_SECS,
    MAX_SOURCES_PER_PERSON, MAX_SOURCE_AGE, MAX_TRACKED_PEOPLE,
};
pub use geo::{haversine_distance_m, match_zone, ZoneConfig, ZoneError, MAX_ZONES};
pub use schemas::{
    house_presence, house_presence_schema, is_valid_person_slug, is_valid_presence_state,
    is_valid_zone_token, presence, presence_schema, presence_signal, presence_signal_schema,
    HousePresenceState, PresenceSignal, PresenceSourceContribution, PresenceSourceKind,
    PresenceState, SignalPayload, SignalValidationError,
};
pub use webhook::{
    sign_presence_webhook, WebhookSecret, MAX_REPLAY_ENTRIES, PRESENCE_SIGNATURE_HEADER,
    PRESENCE_TIMESTAMP_HEADER, PRESENCE_WEBHOOK_MAX_BODY_BYTES, PRESENCE_WEBHOOK_MAX_CONCURRENCY,
    PRESENCE_WEBHOOK_MAX_SKEW_SECS, PRESENCE_WEBHOOK_REPLAY_TTL_SECS,
    PRESENCE_WEBHOOK_REQUEST_TIMEOUT,
};

use schemas::PresenceSignal as Signal;

/// Base manifest secret handle for the signed presence webhook; one handle per person is
/// declared as `secret://presence/webhook/<person>`.
pub const WEBHOOK_SECRET_HANDLE: &str = "secret://presence/webhook";

/// Clock used for trusted evaluation time; injectable so tests stay deterministic.
pub type PresenceClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Configuration for the Presence Adapter.
#[derive(Clone)]
pub struct PresenceAdapterConfig {
    /// Adapter name and `/adapters/<name>` principal suffix.
    pub adapter_name: String,
    /// Owned prefix under which person Things and the house Thing are mounted.
    pub owned_prefix: String,
    /// Tracked person slugs; no other slug can ever receive a signal.
    pub people: Vec<String>,
    /// Fusion weights, zones, thresholds and dwell timers.
    pub fusion: FusionConfig,
    /// Path glob for `clock.tick@1` staleness evaluation; `None` disables re-evaluation.
    pub clock_glob: Option<String>,
    /// Optional local bind address for the signed GPS geofence webhook.
    pub webhook_bind: Option<SocketAddr>,
    /// Per-person HMAC-SHA256 secrets for the webhook. Values are redacted in `Debug`,
    /// zeroed on drop, and Alice's secret only ever authenticates Alice.
    pub webhook_secrets: BTreeMap<String, WebhookSecret>,
    /// Injectable adapter clock; defaults to [`Utc::now`] when `None`. Callers can never
    /// move time with a payload `observed_at`.
    pub clock: Option<PresenceClock>,
}

impl Default for PresenceAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: "presence".to_string(),
            owned_prefix: "/presence".to_string(),
            people: Vec::new(),
            fusion: FusionConfig::default(),
            clock_glob: Some("/clock/**".to_string()),
            webhook_bind: None,
            webhook_secrets: BTreeMap::new(),
            clock: None,
        }
    }
}

impl fmt::Debug for PresenceAdapterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresenceAdapterConfig")
            .field("adapter_name", &self.adapter_name)
            .field("owned_prefix", &self.owned_prefix)
            .field("people", &self.people)
            .field("fusion", &self.fusion)
            .field("clock_glob", &self.clock_glob)
            .field("webhook_bind", &self.webhook_bind)
            .field(
                "webhook_secrets",
                &self.webhook_secrets.keys().collect::<Vec<&String>>(),
            )
            .field(
                "clock",
                &if self.clock.is_some() {
                    "<injected>"
                } else {
                    "<system>"
                },
            )
            .finish()
    }
}

impl PresenceAdapterConfig {
    /// Adds the webhook secret for one tracked person.
    pub fn with_webhook_person_secret(
        mut self,
        person: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Self {
        self.webhook_secrets
            .insert(person.into(), WebhookSecret::new(secret));
        self
    }

    /// Injects the adapter clock (tests use this to drive time deterministically).
    pub fn with_clock(mut self, clock: PresenceClock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Returns the trusted clock, defaulting to the system clock.
    pub fn resolved_clock(&self) -> PresenceClock {
        match &self.clock {
            Some(clock) => Arc::clone(clock),
            None => Arc::new(Utc::now),
        }
    }

    /// Validates names, person slugs, fusion parameters, clock glob and webhook secrecy.
    pub fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty()
            || self.adapter_name == "."
            || self.adapter_name == ".."
        {
            return Err(SdkError::handler(
                "invalid_config",
                "adapter_name must be a non-empty path segment",
            ));
        }
        Path::new(&self.owned_prefix)
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;

        for person in &self.people {
            if !is_valid_person_slug(person) {
                return Err(SdkError::handler(
                    "invalid_config",
                    "person slugs must match [a-z0-9_-]{1,32}",
                ));
            }
        }
        let unique: BTreeSet<&String> = self.people.iter().collect();
        if unique.len() > MAX_TRACKED_PEOPLE {
            return Err(SdkError::handler(
                "invalid_config",
                format!("at most {MAX_TRACKED_PEOPLE} people may be tracked"),
            ));
        }

        self.fusion
            .validate()
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;

        if let Some(glob) = &self.clock_glob {
            PathGlob::new(glob)
                .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        }

        if self.webhook_bind.is_some() && self.webhook_secrets.is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "at least one per-person webhook secret is required when webhook_bind is configured",
            ));
        }
        for (person, secret) in &self.webhook_secrets {
            if !is_valid_person_slug(person) {
                return Err(SdkError::handler(
                    "invalid_config",
                    "webhook secret person slugs must match [a-z0-9_-]{1,32}",
                ));
            }
            if !self.people.iter().any(|tracked| tracked == person) {
                return Err(SdkError::handler(
                    "invalid_config",
                    "webhook secrets may only be configured for tracked people",
                ));
            }
            if !secret.is_valid_length() {
                return Err(SdkError::handler(
                    "invalid_config",
                    format!(
                        "webhook secrets must be {}..={} bytes",
                        WebhookSecret::MIN_LEN,
                        WebhookSecret::MAX_LEN
                    ),
                ));
            }
        }

        Ok(())
    }
}

/// Shared, bounded fusion state plus the mounted path layout.
#[derive(Clone)]
pub(crate) struct PresenceHub {
    engine: Arc<Mutex<FusionEngine>>,
    base: String,
    people: Arc<BTreeSet<String>>,
    house_path: String,
    clock: PresenceClock,
    last_emitted_house: Arc<Mutex<Option<HousePresenceState>>>,
}

impl PresenceHub {
    fn person_path(&self, person: &str) -> String {
        format!("{}/people/{person}", self.base)
    }

    /// Trusted current time from the injected clock.
    pub(crate) fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    fn handle_for(&self, rt: &AdapterRuntime, path: &str, person: &str) -> SdkResult<ThingHandle> {
        rt.thing(path).ok_or_else(|| {
            SdkError::handler(
                "thing_not_mounted",
                format!("no Thing mounted for person '{person}'"),
            )
        })
    }

    /// Validates, stores and fuses one signal, then emits `presence@1` and the house
    /// `occupancy@1` + `presence.house@1` aggregate when it changed.
    ///
    /// `raw_now` must come from the trusted adapter clock. `origin` is the authoritative
    /// [`Origin`] of the submitting principal and `parent` the causally triggering Event.
    pub(crate) fn ingest_and_emit(
        &self,
        rt: &AdapterRuntime,
        person: &str,
        signal: Signal,
        raw_now: DateTime<Utc>,
        parent: Option<&Event>,
        origin: Origin,
    ) -> SdkResult<PresenceState> {
        if !self.people.contains(person) {
            return Err(SdkError::handler(
                "unknown_person",
                format!("person '{person}' is not tracked"),
            ));
        }

        let (update, house, house_provenance) = {
            let mut engine = self.engine.lock();
            let update = engine
                .ingest(person, &signal, raw_now, origin, parent)
                .map_err(rejection_to_sdk)?;
            let house = engine.house();
            let house_provenance = engine.house_provenance();
            (update, house, house_provenance)
        };

        let path = self.person_path(person);
        let handle = self.handle_for(rt, &path, person)?;
        emit_fact(&handle, &update.presence, parent, &update.provenance, rt)?;

        // M16: a house emit failure must never hide the person Fact that was just published,
        // and the attempt itself is always made (the tick path retries it).
        if let Err(err) = self.emit_house(
            rt,
            &house,
            update.presence.updated_at,
            parent,
            &house_provenance,
        ) {
            tracing::warn!(error = %err, "Could not publish who is home after a change");
        }

        Ok(update.presence)
    }

    /// Re-evaluates every person at `tick_now`, emitting only materially changed states.
    pub(crate) fn evaluate_all_and_emit(
        &self,
        rt: &AdapterRuntime,
        tick_now: DateTime<Utc>,
    ) -> SdkResult<()> {
        let (updates, house, house_provenance, evaluated_at) = {
            let mut engine = self.engine.lock();
            let updates = engine.evaluate_all(tick_now);
            let house = engine.house();
            let house_provenance = engine.house_provenance();
            let evaluated_at = engine.last_eval_at().unwrap_or(tick_now);
            (updates, house, house_provenance, evaluated_at)
        };

        // Each tick publishes a fresh fused evaluation for every tracked person: the
        // staleness decay itself is a state update even when the discrete state holds.
        // M16: a failure for one person never aborts the remaining emits.
        for update in &updates {
            let path = self.person_path(&update.person);
            match self.handle_for(rt, &path, &update.person) {
                Ok(handle) => {
                    if let Err(err) =
                        emit_fact(&handle, &update.presence, None, &update.provenance, rt)
                    {
                        tracing::warn!(
                            person = %update.person,
                            error = %err,
                            "Could not publish a presence update"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        person = %update.person,
                        error = %err,
                        "A tracked person is not set up in the hub"
                    );
                }
            }
        }

        // M16: the house aggregate is always attempted, even after a per-person failure.
        if let Err(err) = self.emit_house(rt, &house, evaluated_at, None, &house_provenance) {
            tracing::warn!(error = %err, "Could not publish who is home");
        }

        Ok(())
    }

    fn emit_house(
        &self,
        rt: &AdapterRuntime,
        house: &HouseSnapshot,
        now: DateTime<Utc>,
        parent: Option<&Event>,
        provenance: &FusionProvenance,
    ) -> SdkResult<()> {
        let handle = rt
            .thing(&self.house_path)
            .ok_or_else(|| SdkError::handler("thing_not_mounted", "no house Thing mounted"))?;
        let payload = house.to_payload(now);

        {
            // M16: the last successfully emitted aggregate is tracked so identical ticks are
            // free, and a failed emit is retried on the next evaluation.
            let last = self.last_emitted_house.lock();
            if last.as_ref().is_some_and(|previous| {
                previous.occupied == payload.occupied
                    && previous.home_count == payload.home_count
                    && previous.tracked_count == payload.tracked_count
                    && previous.occupants == payload.occupants
            }) {
                return Ok(());
            }
        }

        let occupancy = OccupancyState {
            occupied: house.occupied,
        };
        emit_fact(&handle, &occupancy, parent, provenance, rt)?;
        emit_fact(&handle, &payload, parent, provenance, rt)?;
        self.last_emitted_house.lock().replace(payload);
        Ok(())
    }
}

/// Maps an untrusted-signal rejection onto a structured handler error.
fn rejection_to_sdk(rejection: IngestRejection) -> SdkError {
    match rejection {
        IngestRejection::UnknownPerson => {
            SdkError::handler("unknown_person", "person is not tracked by this adapter")
        }
        IngestRejection::FutureObservedAt => SdkError::handler(
            "future_observed_at",
            "observed_at is more than 60 seconds ahead of the trusted clock",
        ),
        IngestRejection::ObservedAtTooOld => SdkError::handler(
            "stale_observed_at",
            "observed_at is older than the maximum source age",
        ),
        IngestRejection::OutOfOrderObservedAt => SdkError::handler(
            "out_of_order_observed_at",
            "observed_at is not newer than the stored reading for this source",
        ),
    }
}

/// Emits `payload` as a Fact, deriving it from the least-trusted trigger so `wrath-core`'s
/// monotonic provenance (taint flags and hop budget) is never laundered back down.
fn emit_fact<T: TypedSchema>(
    handle: &ThingHandle,
    payload: &T,
    request: Option<&Event>,
    provenance: &FusionProvenance,
    rt: &AdapterRuntime,
) -> SdkResult<()> {
    let own_origin = rt.ctx().manifest().principal_kind.origin();
    let parent = if provenance.is_tainted_beyond(own_origin) {
        provenance.trigger.as_ref().or(request)
    } else {
        request
    };

    match parent {
        Some(parent) => {
            handle.emit_typed_caused_by(parent, payload)?;
        }
        None => {
            handle.emit_typed(payload)?;
        }
    }
    Ok(())
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) -> SdkResult<()> {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
    Ok(())
}

fn normalized_base(prefix: &str) -> String {
    if prefix == "/" {
        String::new()
    } else {
        prefix.trim_end_matches('/').to_string()
    }
}

/// Handle returned when building the adapter with a webhook, letting tests inspect the
/// actual bound address when port `0` was requested, and read the current fusion state.
pub struct PresenceHandle {
    engine: Arc<Mutex<FusionEngine>>,
    bound_addr: watch::Receiver<Option<SocketAddr>>,
    webhook_enabled: bool,
}

impl PresenceHandle {
    /// Returns the bound webhook address once the server has started.
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.borrow()
    }

    /// Waits up to five seconds for the webhook server to report its bound address.
    pub async fn wait_bound_addr(&self) -> SdkResult<SocketAddr> {
        if !self.webhook_enabled {
            return Err(SdkError::handler(
                "webhook_disabled",
                "no webhook bind address was configured",
            ));
        }
        let mut rx = self.bound_addr.clone();
        let wait = async {
            loop {
                let current = *rx.borrow();
                if let Some(addr) = current {
                    return Ok(addr);
                }
                if rx.changed().await.is_err() {
                    return Err(SdkError::Disconnected(
                        "presence webhook never reported a bound address".to_string(),
                    ));
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .map_err(|_| SdkError::Timeout("presence webhook bind timed out".to_string()))?
    }

    /// Returns the last fused state for `person`.
    pub fn presence(&self, person: &str) -> Option<PresenceState> {
        self.engine.lock().presence(person)
    }

    /// Returns the house aggregate at the last evaluation.
    pub fn house(&self) -> HouseSnapshot {
        self.engine.lock().house()
    }

    /// Returns the monotonic evaluation watermark, if the engine has evaluated at all.
    pub fn last_eval_at(&self) -> Option<DateTime<Utc>> {
        self.engine.lock().last_eval_at()
    }
}

/// Builder entry point for the Presence Adapter.
pub struct PresenceAdapter;

impl PresenceAdapter {
    /// Builds the adapter, discarding the inspection handle.
    pub fn build(config: PresenceAdapterConfig) -> SdkResult<Arc<AdapterApp>> {
        Self::build_with_handle(config).map(|(app, _handle)| app)
    }

    /// Builds the adapter plus a [`PresenceHandle`] for bound-address and state inspection.
    pub fn build_with_handle(
        config: PresenceAdapterConfig,
    ) -> SdkResult<(Arc<AdapterApp>, PresenceHandle)> {
        config.validate()?;

        let people_vec: Vec<String> = config
            .people
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let engine = FusionEngine::new(config.fusion.clone(), &people_vec)
            .map_err(|err| SdkError::handler("invalid_fusion_config", err.to_string()))?;
        let engine = Arc::new(Mutex::new(engine));

        let base = normalized_base(&config.owned_prefix);
        let house_path = format!("{base}/house");
        let people: Arc<BTreeSet<String>> = Arc::new(people_vec.iter().cloned().collect());
        let clock = config.resolved_clock();
        let hub = Arc::new(PresenceHub {
            engine: Arc::clone(&engine),
            base,
            people: Arc::clone(&people),
            house_path: house_path.clone(),
            clock: Arc::clone(&clock),
            last_emitted_house: Arc::new(Mutex::new(None)),
        });

        let (bound_tx, bound_rx) = watch::channel(None);

        let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
            .version(env!("CARGO_PKG_VERSION"))
            .egress(EgressRule::None)
            .register_schema(schemas::presence_schema())
            .register_schema(schemas::presence_signal_schema())
            .register_schema(schemas::house_presence_schema())
            .register_schema(wrath_adapter_sdk::schemas::occupancy_schema())
            .emit_schema(schemas::presence())
            .emit_schema(schemas::house_presence())
            .emit_schema(wrath_adapter_sdk::schemas::occupancy());

        // H5: an adapter that ingests HTTP webhooks is untrusted by construction, exactly
        // like `wrath-adapter-http`, so nothing it emits can pass for adapter-authored data.
        if config.webhook_bind.is_some() {
            builder = builder.principal_kind(PrincipalKind::ExternalUntrusted);
        }
        // L19: only advertise the secret capability when a webhook is actually served.
        if config.webhook_bind.is_some() {
            for person in config.webhook_secrets.keys() {
                builder = builder.secret_direct_local(format!("{WEBHOOK_SECRET_HANDLE}/{person}"));
            }
        }
        if config.clock_glob.is_some() {
            builder = builder.allow_clock_ticks();
        }

        for person in &people_vec {
            let person_path = format!("{}/people/{person}", hub.base);
            builder = builder.mount_thing(
                &person_path,
                vec![schemas::presence()],
                vec![schemas::presence_signal()],
            )?;

            let handler_hub = Arc::clone(&hub);
            let handler_person = person.clone();
            builder = builder.on_request_typed::<Signal, _, _>(
                &person_path,
                move |req: RequestContext, signal: Signal| {
                    let hub = Arc::clone(&handler_hub);
                    let person = handler_person.clone();
                    async move {
                        signal
                            .validate()
                            .map_err(|err| SdkError::handler("invalid_signal", err.to_string()))?;

                        // H5: a manual override is an authoritative human statement; anything
                        // else (adapter, agent, externally tainted input) may not forge it.
                        let origin = req.event.provenance().origin;
                        if matches!(&signal.signal, SignalPayload::Manual { .. })
                            && origin != Origin::Human
                        {
                            return Err(SdkError::handler(
                                "forbidden_origin",
                                "manual presence override requires Human origin",
                            ));
                        }

                        let now = hub.now();
                        let presence = hub.ingest_and_emit(
                            &req.runtime,
                            &person,
                            signal,
                            now,
                            Some(&req.event),
                            origin,
                        )?;
                        HandlerResponse::typed(&presence)
                    }
                },
            )?;
        }

        builder = builder.mount_thing(
            &house_path,
            vec![
                wrath_adapter_sdk::schemas::occupancy(),
                schemas::house_presence(),
            ],
            Vec::new(),
        )?;

        let clock_hub = Arc::clone(&hub);
        let clock_glob = config.clock_glob.clone();
        builder = builder.on_run(move |rt| {
            let hub = Arc::clone(&clock_hub);
            let glob = clock_glob.clone();
            async move {
                let Some(glob) = glob else {
                    return wait_for_shutdown(rt.shutdown()).await;
                };
                let rt_for_ticks = rt.clone();
                run_clock_poller(&rt, glob, move |tick, _event| {
                    let hub = Arc::clone(&hub);
                    let rt = rt_for_ticks.clone();
                    async move { hub.evaluate_all_and_emit(&rt, tick.emitted_at) }
                })
                .await
            }
        });

        let webhook_hub = Arc::clone(&hub);
        let webhook_secrets = config.webhook_secrets.clone();
        let webhook_bind = config.webhook_bind;
        let webhook_people = Arc::clone(&people);
        let webhook_clock = Arc::clone(&clock);
        let bound_tx_hook = bound_tx.clone();
        builder = builder.on_run(move |rt| {
            let hub = Arc::clone(&webhook_hub);
            let secrets = webhook_secrets.clone();
            let people = Arc::clone(&webhook_people);
            let clock = Arc::clone(&webhook_clock);
            let tx = bound_tx_hook.clone();
            async move {
                let Some(bind) = webhook_bind else {
                    return wait_for_shutdown(rt.shutdown()).await;
                };
                let listener = TcpListener::bind(bind).await.map_err(SdkError::from)?;
                let local = listener.local_addr().map_err(SdkError::from)?;
                let _ = tx.send(Some(local));

                let router =
                    webhook::build_presence_router(rt.clone(), hub, secrets, people, clock);
                let mut shutdown = rt.shutdown();
                axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        while !*shutdown.borrow() {
                            if shutdown.changed().await.is_err() {
                                break;
                            }
                        }
                    })
                    .await
                    .map_err(|err| {
                        SdkError::Protocol(format!("presence webhook server terminated: {err}"))
                    })
            }
        });

        let app = Arc::new(builder.build()?);
        let handle = PresenceHandle {
            engine,
            bound_addr: bound_rx,
            webhook_enabled: config.webhook_bind.is_some(),
        };
        Ok((app, handle))
    }
}
