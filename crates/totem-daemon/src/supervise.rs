//! Keeps device integrations isolated from the hub and from each other.
//!
//! Each configured integration gets its own task that starts it, watches the Adapters it
//! started, and on failure stops them, publishes a plain-words status and tries again after
//! a [`Backoff`] delay. Nothing an integration does can abort the hub.
//!
//! Status lives on a [`watch`] board (`id -> IntegrationStatus`). The
//! [`IntegrationStatusAdapter`] republishes every change as a retained
//! `integration.status@1` Fact at `/system/integrations/<id>`, through the same public
//! Adapter API every other Adapter uses.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, CoreError, EgressRule,
    Event, Grant, GrantEffect, GrantTarget, Origin, Path as TotemPath, PathGlob, PrincipalId,
    PrincipalKind, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor, ThingId,
};

use crate::integrations::{
    display_name, human_duration, plain_failure, running_health, Backoff, IntegrationState,
    IntegrationStatus, BACKOFF_RESET_AFTER, INTEGRATION_STATUS_PREFIX, INTEGRATION_STATUS_SCHEMA,
};
use totem_adapter_sdk::HealthReport;
use totem_core::kernel::principal_is_or_descends_from;

/// The latest `adapter.health@1` each Adapter published, keyed by the Adapter's principal.
/// Filled by [`HealthWatcher`], read by [`supervise_integration`] while an integration runs.
pub type HealthInbox = Arc<StdMutex<BTreeMap<PrincipalId, HealthReport>>>;

fn reports_for(inbox: &HealthInbox, principals: &[PrincipalId]) -> Vec<HealthReport> {
    inbox
        .lock()
        .map(|reports| {
            reports
                .iter()
                .filter(|(emitter, _)| {
                    principals
                        .iter()
                        .any(|principal| principal_is_or_descends_from(emitter, principal))
                })
                .map(|(_, report)| report.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn forget_health(inbox: &HealthInbox, principals: &[PrincipalId]) {
    if let Ok(mut reports) = inbox.lock() {
        reports.retain(|emitter, _| {
            !principals
                .iter()
                .any(|principal| principal_is_or_descends_from(emitter, principal))
        });
    }
}

/// Live status of every configured integration, keyed by id.
pub type StatusBoard = BTreeMap<String, IntegrationStatus>;

/// Outcome of one start attempt: the principals it managed to start, and whether it worked.
pub struct StartAttempt {
    /// Every Adapter principal the attempt started, even when it failed half way.
    pub principals: Vec<PrincipalId>,
    /// `Err` carries the raw error text; it is rephrased before anyone sees it.
    pub result: Result<(), String>,
}

/// Boxed future returned by a [`StartFn`].
pub type StartFuture = Pin<Box<dyn Future<Output = StartAttempt> + Send>>;

/// Every principal an attempt has started so far, filled in while it runs, so an attempt
/// that is stopped or times out half way can still be cleaned up.
pub type StartedPrincipals = Arc<StdMutex<Vec<PrincipalId>>>;

/// Starts one integration by id, recording each principal it starts in the collector.
pub type StartFn = Arc<dyn Fn(&'static str, StartedPrincipals) -> StartFuture + Send + Sync>;

/// How often a running integration's Adapters are checked.
const WATCH_INTERVAL: Duration = Duration::from_millis(500);

/// Upper bound for one start attempt, so a hung handshake becomes a retry.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Current Unix time in milliseconds.
pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn update_board(
    board: &watch::Sender<StatusBoard>,
    id: &str,
    state: IntegrationState,
    message: Option<String>,
    retry_at_ms: Option<i64>,
) {
    let now = now_ms();
    board.send_modify(|statuses| {
        statuses
            .entry(id.to_string())
            .or_insert_with(|| IntegrationStatus::starting(id, now))
            .transition(state, message, retry_at_ms, now);
    });
}

/// Returns the first dead Adapter's failure text, if any principal stopped running.
fn first_failure(supervisor: &Supervisor, principals: &[PrincipalId]) -> Option<String> {
    principals
        .iter()
        .find_map(|principal| match supervisor.status(principal) {
            Some(AdapterStatus::Failed { message }) => Some(message),
            Some(AdapterStatus::Stopped) | None => Some("stopped unexpectedly".to_string()),
            Some(AdapterStatus::Starting | AdapterStatus::Running) => None,
        })
}

fn stop_all(supervisor: &Supervisor, health: &HealthInbox, principals: &[PrincipalId]) {
    for principal in principals {
        supervisor.stop_adapter(principal);
    }
    forget_health(health, principals);
}

/// Sets the board entry only when something visible changes, so watchers wake on changes.
fn set_board_if_changed(
    board: &watch::Sender<StatusBoard>,
    id: &str,
    state: IntegrationState,
    message: Option<String>,
    retry_at_ms: Option<i64>,
) -> bool {
    let now = now_ms();
    board.send_if_modified(|statuses| {
        let status = statuses
            .entry(id.to_string())
            .or_insert_with(|| IntegrationStatus::starting(id, now));
        if status.state == state && status.message == message && status.retry_at_ms == retry_at_ms {
            return false;
        }
        status.transition(state, message, retry_at_ms, now);
        true
    })
}

fn collected(started: &StartedPrincipals) -> Vec<PrincipalId> {
    started.lock().map(|list| list.clone()).unwrap_or_default()
}

/// Logs a change of a running integration's own health once, in plain words.
fn log_health(
    name: &str,
    state: IntegrationState,
    message: Option<&str>,
    last_logged: &mut Option<String>,
) {
    match (state, message) {
        (IntegrationState::Running, None) => {
            if last_logged.take().is_some() {
                tracing::info!("{name} is working again");
            }
        }
        (_, Some(message)) if last_logged.as_deref() != Some(message) => {
            if state == IntegrationState::Retrying {
                tracing::warn!("{name} is not working: {message}. It keeps trying on its own");
            } else {
                tracing::warn!("{name} is not fully working: {message}");
            }
            *last_logged = Some(message.to_string());
        }
        _ => {}
    }
}

/// Runs one integration until `shutdown` fires, restarting it with backoff on failure.
///
/// When `shutdown` fires, every Adapter the integration started is stopped (which revokes
/// its grants) before the status turns `stopped`, so turning an integration off or
/// removing it leaves nothing running.
pub async fn supervise_integration(
    id: &'static str,
    start: StartFn,
    supervisor: Arc<Supervisor>,
    board: watch::Sender<StatusBoard>,
    health: HealthInbox,
    mut shutdown: watch::Receiver<bool>,
) {
    let name = display_name(id);
    let mut backoff = Backoff::default();
    let mut last_logged: Option<String> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }

        let started: StartedPrincipals = Arc::default();
        let attempt = tokio::select! {
            attempt = tokio::time::timeout(ATTEMPT_TIMEOUT, start(id, Arc::clone(&started))) => match attempt {
                Ok(attempt) => attempt,
                Err(_) => StartAttempt {
                    principals: collected(&started),
                    result: Err("did not become ready in time".to_string()),
                },
            },
            _ = shutdown.changed() => {
                stop_all(&supervisor, &health, &collected(&started));
                break;
            }
        };

        let raw_failure = match attempt.result {
            Ok(()) => {
                // Alive is not the same as working: what the integration reports about its
                // own connections decides what people see while its task runs.
                let parts = attempt.principals.len();
                let (state, message, retry_at) =
                    running_health(&reports_for(&health, &attempt.principals), parts);
                update_board(&board, id, state, message.clone(), retry_at);
                // After a failure, it is working again only once it stays up as long as the
                // backoff takes to reset: a restart that fails again at once is the same failure
                // going on, and is not logged again.
                let mut recovering =
                    state == IntegrationState::Running && message.is_none() && last_logged.is_some();
                if !recovering {
                    log_health(name, state, message.as_deref(), &mut last_logged);
                }
                let started = tokio::time::Instant::now();
                let mut tick = tokio::time::interval(WATCH_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let failure = loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            if let Some(message) = first_failure(&supervisor, &attempt.principals) {
                                break Some(message);
                            }
                            let (state, message, retry_at) =
                                running_health(&reports_for(&health, &attempt.principals), parts);
                            let changed = set_board_if_changed(&board, id, state, message.clone(), retry_at);
                            if changed || (recovering && started.elapsed() >= BACKOFF_RESET_AFTER) {
                                log_health(name, state, message.as_deref(), &mut last_logged);
                                recovering = false;
                            }
                        }
                        _ = shutdown.changed() => break None,
                    }
                };
                let Some(failure) = failure else {
                    stop_all(&supervisor, &health, &attempt.principals);
                    break;
                };
                if started.elapsed() >= BACKOFF_RESET_AFTER {
                    backoff.reset();
                }
                failure
            }
            Err(message) => message,
        };
        stop_all(&supervisor, &health, &attempt.principals);

        // A fault in the integration's own code reads the same every time; the panic's own
        // words are for the log.
        let fault = totem_adapter_sdk::panic_detail(&raw_failure).map(str::to_string);
        let message = match fault {
            Some(_) => totem_adapter_sdk::PANIC_REASON.to_string(),
            None => plain_failure(&raw_failure),
        };
        let delay = backoff.next_delay();
        let retry_at = now_ms().saturating_add(i64::try_from(delay.as_millis()).unwrap_or(0));
        update_board(
            &board,
            id,
            IntegrationState::Retrying,
            Some(message.clone()),
            Some(retry_at),
        );
        if last_logged.as_deref() == Some(message.as_str()) {
            tracing::debug!(integration = id, error = %raw_failure, "integration retry failed");
        } else {
            tracing::warn!(
                "{name} stopped working: {message}. Trying again in {}, then less often until it recovers",
                human_duration(delay)
            );
            if let Some(fault) = &fault {
                tracing::warn!("What went wrong in {name}, for a report: {fault}");
            }
            tracing::debug!(integration = id, error = %raw_failure, "integration failure detail");
            last_logged = Some(message);
        }

        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = shutdown.changed() => break,
        }
    }

    update_board(&board, id, IntegrationState::Stopped, None, None);
}

/// Wraps `adapter` so a panic in its task stops it as failed, with
/// [`totem_adapter_sdk::PANIC_REASON`], instead of leaving it marked running with nothing
/// behind it: its supervisor then shows it not working and starts it again.
///
/// Integrations built on the SDK catch their own runners' and handlers' panics; this covers
/// the rest, and everything an adapter runs in its own task.
pub fn catch_panics(adapter: Arc<dyn Adapter>) -> Arc<dyn Adapter> {
    Arc::new(PanicGuard { inner: adapter })
}

struct PanicGuard {
    inner: Arc<dyn Adapter>,
}

#[async_trait]
impl Adapter for PanicGuard {
    fn manifest(&self) -> &AdapterManifest {
        self.inner.manifest()
    }

    async fn run(&self, ctx: AdapterContext, shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        totem_adapter_sdk::catch_panic(self.inner.run(ctx, shutdown))
            .await
            .unwrap_or_else(|message| Err(totem_adapter_sdk::panic_failure(&message)))
    }
}

/// Collects every Adapter's `adapter.health@1` into a [`HealthInbox`].
///
/// Adapters that keep running while their device or service is away (they reconnect or
/// poll again on their own) report their connection this way; [`supervise_integration`]
/// turns those reports into what the integration's status says.
pub struct HealthWatcher {
    manifest: AdapterManifest,
    inbox: HealthInbox,
}

impl HealthWatcher {
    /// Principal the watcher runs as.
    pub const PRINCIPAL: &'static str = "/adapters/integration-health";

    /// Builds the watcher feeding `inbox`.
    pub fn new(inbox: HealthInbox) -> Result<Self, CoreError> {
        let principal = PrincipalId::new(Self::PRINCIPAL)?;
        let manifest = AdapterManifest {
            name: "totem-integration-health".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: TotemPath::new(Self::PRINCIPAL)?,
            is_policy_adapter: false,
            schemas_emitted: Vec::new(),
            schemas_accepted: Vec::new(),
            bus_grants: vec![Grant::new(
                principal,
                BusAction::Receive,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(SchemaName::adapter_health()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true)],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Ok(Self { manifest, inbox })
    }
}

#[async_trait]
impl Adapter for HealthWatcher {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        let reports = ctx.subscribe_observer(
            totem_core::RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(SchemaName::adapter_health()),
            )
            .with_retained(true),
            totem_core::DeliveryClass::Latest { capacity: 256 },
        );
        loop {
            let delivery = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                delivery = reports.recv() => delivery,
            };
            let Some(delivery) = delivery else {
                return Ok(());
            };
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            let event = delivery.event;
            // The core accepts a Fact on an owned Thing only from its owner, so the emitter is
            // the Adapter whose connection this is.
            match serde_json::from_value::<HealthReport>(event.payload) {
                Ok(report) => {
                    if let Ok(mut inbox) = self.inbox.lock() {
                        inbox.insert(event.emitter, report);
                    }
                }
                Err(err) => tracing::debug!(error = %err, "ignoring an unreadable health report"),
            }
        }
    }
}

/// Publishes the status board as retained `integration.status@1` Facts.
///
/// When an integration leaves the board (it was removed), its status Thing is unmounted so
/// its last status is no longer replayed.
pub struct IntegrationStatusAdapter {
    manifest: AdapterManifest,
    board: watch::Receiver<StatusBoard>,
    mounted: watch::Sender<std::collections::BTreeSet<String>>,
}

impl IntegrationStatusAdapter {
    /// Principal the status publisher runs as.
    pub const PRINCIPAL: &'static str = "/adapters/integrations";

    /// Builds the publisher over `board`.
    pub fn new(board: watch::Receiver<StatusBoard>) -> Result<Self, CoreError> {
        let principal = PrincipalId::new(Self::PRINCIPAL)?;
        let owned_prefix = TotemPath::new(INTEGRATION_STATUS_PREFIX)?;
        let schema = status_schema_name()?;
        let bus_path = TotemPath::new("/system/bus")?;
        let glob = PathGlob::new(format!("{INTEGRATION_STATUS_PREFIX}/**"))?;
        let manifest = AdapterManifest {
            name: "totem-integration-status".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![schema.clone()],
            schemas_accepted: Vec::new(),
            bus_grants: vec![
                Grant::new(
                    principal.clone(),
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(bus_path),
                    SchemaPattern::Exact(schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal,
                    BusAction::Emit,
                    GrantTarget::PathGlob(glob),
                    SchemaPattern::Exact(schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Ok(Self {
            manifest,
            board,
            mounted: watch::Sender::new(std::collections::BTreeSet::new()),
        })
    }

    /// Ids whose status Thing is currently mounted, updated after each publish, so the hub
    /// can wait for a removed integration's status to be gone.
    pub fn mounted_watcher(&self) -> watch::Receiver<std::collections::BTreeSet<String>> {
        self.mounted.subscribe()
    }
}

fn status_schema_name() -> Result<SchemaName, CoreError> {
    SchemaName::parse(INTEGRATION_STATUS_SCHEMA)
}

fn status_schema() -> Result<Schema, CoreError> {
    let json_schema = serde_json::json!({
        "type": "object",
        "required": ["id", "name", "state", "since_ms"],
        "properties": {
            "id": {"type": "string"},
            "name": {"type": "string"},
            "state": {"enum": ["starting", "running", "failed", "retrying", "stopped"]},
            "message": {"type": "string"},
            "since_ms": {"type": "integer"},
            "retry_at_ms": {"type": "integer"}
        }
    });
    Ok(Schema::new(status_schema_name()?, json_schema)
        .with_retained(true)
        .with_description("Whether one configured integration is working, and why not."))
}

fn mount_status_thing(ctx: &AdapterContext, path: &TotemPath) -> Result<ThingId, CoreError> {
    match ctx.register_thing(path.clone(), vec![status_schema_name()?], Vec::new()) {
        Ok(id) => Ok(id),
        Err(CoreError::PathAlreadyMounted(_)) => {
            let token = ctx.mint_stream_token(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                30,
            )?;
            let session = ctx.open_session(&token)?;
            session
                .resolve_path(path)
                .ok_or_else(|| CoreError::PathNotFound(path.to_string()))
        }
        Err(err) => Err(err),
    }
}

#[async_trait]
impl Adapter for IntegrationStatusAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        ctx.register_schema(status_schema()?)?;
        let schema = status_schema_name()?;
        let mut board = self.board.clone();
        let mut things: BTreeMap<String, (ThingId, TotemPath)> = BTreeMap::new();
        let mut published: BTreeMap<String, IntegrationStatus> = BTreeMap::new();

        loop {
            let snapshot = board.borrow_and_update().clone();
            let removed: Vec<String> = things
                .keys()
                .filter(|id| !snapshot.contains_key(*id))
                .cloned()
                .collect();
            for id in removed {
                published.remove(&id);
                if let Some((_, path)) = things.remove(&id) {
                    if let Err(err) = ctx.unmount_owned(&path) {
                        tracing::debug!(error = %err, "integration status was already unmounted");
                    }
                }
            }
            for (id, status) in snapshot {
                if published.get(&id) == Some(&status) {
                    continue;
                }
                let payload = serde_json::to_value(&status)
                    .map_err(|err| CoreError::Adapter(err.to_string()))?;
                let path = TotemPath::new(format!("{INTEGRATION_STATUS_PREFIX}/{id}"))?;
                let cached = things.get(&id).map(|(thing_id, _)| *thing_id);
                let thing_id = match cached {
                    Some(thing_id) => thing_id,
                    None => mount_status_thing(&ctx, &path)?,
                };
                let fact = |thing_id| {
                    Event::fact(
                        thing_id,
                        path.clone(),
                        schema.clone(),
                        payload.clone(),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    )
                };
                let thing_id = match ctx.emit(fact(thing_id)) {
                    Ok(_) => thing_id,
                    // A cached Thing that went away (removed, then added again): mount afresh.
                    Err(_) if cached.is_some() => {
                        let fresh = mount_status_thing(&ctx, &path)?;
                        ctx.emit(fact(fresh))?;
                        fresh
                    }
                    Err(err) => return Err(err),
                };
                things.insert(id.clone(), (thing_id, path));
                published.insert(id, status);
            }
            self.mounted.send_if_modified(|mounted| {
                let now: std::collections::BTreeSet<String> = things.keys().cloned().collect();
                if *mounted == now {
                    false
                } else {
                    *mounted = now;
                    true
                }
            });

            tokio::select! {
                changed = board.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use totem_core::EventBus;

    fn failing_start(attempts: Arc<AtomicUsize>) -> StartFn {
        Arc::new(move |_id, _started| {
            let attempts = Arc::clone(&attempts);
            Box::pin(async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                StartAttempt {
                    principals: Vec::new(),
                    result: Err("adapter 'hue' failed: I/O: Connection refused".to_string()),
                }
            })
        })
    }

    /// Runs for one second, then fails, like a device connection that drops.
    struct DiesLater {
        manifest: AdapterManifest,
    }

    impl DiesLater {
        fn new() -> Self {
            let principal = PrincipalId::new("/adapters/dies-later").expect("principal");
            Self {
                manifest: AdapterManifest {
                    name: "dies-later".to_string(),
                    version: "0.0.0".to_string(),
                    principal,
                    principal_kind: PrincipalKind::Adapter,
                    subscriber_class: SubscriberClass::Standard,
                    owned_prefix: TotemPath::new("/adapters/dies-later").expect("prefix"),
                    is_policy_adapter: false,
                    schemas_emitted: Vec::new(),
                    schemas_accepted: Vec::new(),
                    bus_grants: Vec::new(),
                    sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
                },
            }
        }
    }

    #[async_trait]
    impl Adapter for DiesLater {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            _ctx: AdapterContext,
            _shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Err(CoreError::Adapter("bridge went away: connection refused".to_string()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_integration_that_dies_later_is_marked_and_restarted() {
        let bus = EventBus::new("test");
        let supervisor = Supervisor::new(bus);
        let (board_tx, mut board_rx) = watch::channel(StatusBoard::new());
        let (stop_tx, stop_rx) = watch::channel(false);
        let starts = Arc::new(AtomicUsize::new(0));

        let start: StartFn = {
            let supervisor = Arc::clone(&supervisor);
            let starts = Arc::clone(&starts);
            Arc::new(move |_id, _started| {
                let supervisor = Arc::clone(&supervisor);
                let starts = Arc::clone(&starts);
                Box::pin(async move {
                    starts.fetch_add(1, Ordering::SeqCst);
                    let adapter: Arc<dyn Adapter> = Arc::new(DiesLater::new());
                    match supervisor.start_root_adapter(adapter) {
                        Ok(handle) => StartAttempt {
                            principals: vec![handle.principal],
                            result: Ok(()),
                        },
                        Err(err) => StartAttempt {
                            principals: Vec::new(),
                            result: Err(err.to_string()),
                        },
                    }
                })
            })
        };
        let task = tokio::spawn(supervise_integration(
            "mqtt",
            start,
            Arc::clone(&supervisor),
            board_tx,
            HealthInbox::default(),
            stop_rx,
        ));

        let state_of = |board: &StatusBoard| board.get("mqtt").map(|status| status.state);
        board_rx
            .wait_for(|board| state_of(board) == Some(IntegrationState::Running))
            .await
            .expect("running");
        let retrying = board_rx
            .wait_for(|board| state_of(board) == Some(IntegrationState::Retrying))
            .await
            .expect("retrying")
            .get("mqtt")
            .cloned()
            .expect("status");
        assert_eq!(
            retrying.message.as_deref(),
            Some("Could not connect: nothing is answering at that address")
        );
        board_rx
            .wait_for(|board| state_of(board) == Some(IntegrationState::Running))
            .await
            .expect("restarted after the backoff");
        assert_eq!(starts.load(Ordering::SeqCst), 2);

        stop_tx.send(true).expect("task listens");
        task.await.expect("supervision ends");
    }

    /// Runs until it is told to stop.
    struct RunsUntilStopped {
        manifest: AdapterManifest,
    }

    #[async_trait]
    impl Adapter for RunsUntilStopped {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            _ctx: AdapterContext,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn stopping_an_integration_stops_the_adapters_it_started() {
        let bus = EventBus::new("test");
        let supervisor = Supervisor::new(bus);
        let (board_tx, mut board_rx) = watch::channel(StatusBoard::new());
        let (stop_tx, stop_rx) = watch::channel(false);
        let principal = PrincipalId::new("/adapters/runs-until-stopped").expect("principal");

        let start: StartFn = {
            let supervisor = Arc::clone(&supervisor);
            let principal = principal.clone();
            Arc::new(move |_id, started| {
                let supervisor = Arc::clone(&supervisor);
                let principal = principal.clone();
                Box::pin(async move {
                    let mut manifest = DiesLater::new().manifest;
                    manifest.name = "runs-until-stopped".to_string();
                    manifest.principal = principal.clone();
                    manifest.owned_prefix = TotemPath::new(principal.as_str()).expect("prefix");
                    let adapter: Arc<dyn Adapter> = Arc::new(RunsUntilStopped { manifest });
                    let result = supervisor
                        .start_root_adapter(adapter)
                        .map(|_| ())
                        .map_err(|err| err.to_string());
                    if let Ok(mut list) = started.lock() {
                        list.push(principal.clone());
                    }
                    StartAttempt {
                        principals: vec![principal],
                        result,
                    }
                })
            })
        };
        let task = tokio::spawn(supervise_integration(
            "lifx",
            start,
            Arc::clone(&supervisor),
            board_tx,
            HealthInbox::default(),
            stop_rx,
        ));
        board_rx
            .wait_for(|board| board.get("lifx").map(|s| s.state) == Some(IntegrationState::Running))
            .await
            .expect("running");
        assert_eq!(supervisor.status(&principal), Some(AdapterStatus::Running));

        stop_tx.send(true).expect("task listens");
        task.await.expect("supervision ends");
        assert!(
            !matches!(
                supervisor.status(&principal),
                Some(AdapterStatus::Running | AdapterStatus::Starting)
            ),
            "the integration's Adapter must not outlive it"
        );
        assert_eq!(
            board_rx.borrow().get("lifx").map(|s| s.state),
            Some(IntegrationState::Stopped)
        );
    }

    /// Collects what the hub logs, so a test can count the lines a failure wrote.
    #[derive(Clone, Default)]
    struct LogLines(Arc<StdMutex<Vec<u8>>>);

    impl std::io::Write for LogLines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log lines").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogLines {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl LogLines {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("log lines")).into_owned()
        }
    }

    /// Supervises `id`, started by `start`, until it has been restarted twice, and returns the
    /// three times it was seen not working.
    async fn three_failures(id: &'static str, start: StartFn, supervisor: Arc<Supervisor>) -> Vec<IntegrationStatus> {
        let (board_tx, mut board_rx) = watch::channel(StatusBoard::new());
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(supervise_integration(id, start, supervisor, board_tx, HealthInbox::default(), stop_rx));
        let state_of = |board: &StatusBoard| board.get(id).map(|status| status.state);
        let mut failures = Vec::new();
        for _ in 0..3 {
            // Paused time runs ahead while nothing happens: a minute is far past any backoff here.
            let status = tokio::time::timeout(
                Duration::from_secs(60),
                board_rx.wait_for(|board| state_of(board) == Some(IntegrationState::Retrying)),
            )
            .await
            .expect("shown not working within a minute")
            .expect("board stays open")
            .get(id)
            .cloned()
            .expect("status");
            failures.push(status);
            board_rx
                .wait_for(|board| state_of(board) != Some(IntegrationState::Retrying))
                .await
                .expect("started again");
        }
        stop_tx.send(true).expect("task listens");
        task.await.expect("supervision ends");
        failures
    }

    fn assert_panics_are_plain_and_backed_off(failures: &[IntegrationStatus], starts: usize, log: &str) {
        for failure in failures {
            let message = failure.message.as_deref().expect("a reason");
            assert_eq!(message, totem_adapter_sdk::PANIC_REASON);
            assert!(!crate::integrations::reads_internal(message), "{message}");
            assert!(!message.contains("on purpose"), "the panic's own words stay in the log: {message}");
        }
        let delays: Vec<i64> = failures
            .iter()
            .map(|failure| (failure.retry_at_ms.expect("a retry time") - failure.since_ms + 500) / 1000)
            .collect();
        assert_eq!(delays, [5, 10, 20], "the usual backoff");
        assert!(starts >= 3, "restarted after each failure, started {starts} times");
        assert_eq!(log.matches("stopped working").count(), 1, "logged once:\n{log}");
        assert_eq!(log.matches("on purpose").count(), 1, "the panic's own words logged once:\n{log}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_integration_that_panics_is_shown_not_working_logged_once_and_restarted() {
        let log = LogLines::default();
        let _logging = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(log.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .finish(),
        );
        let supervisor = Supervisor::new(EventBus::new("test"));
        let starts = Arc::new(AtomicUsize::new(0));
        let start: StartFn = {
            let supervisor = Arc::clone(&supervisor);
            let starts = Arc::clone(&starts);
            Arc::new(move |_id, _started| {
                let supervisor = Arc::clone(&supervisor);
                let starts = Arc::clone(&starts);
                Box::pin(async move {
                    starts.fetch_add(1, Ordering::SeqCst);
                    // An integration built like every device integration, whose connection to
                    // its device panics on purpose.
                    let app = totem_adapter_sdk::AdapterApp::builder("panics-on-purpose", "/panics-on-purpose")
                        .expect("builder")
                        .on_run(|_rt| async move {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            panic!("a fault on purpose");
                        })
                        .build()
                        .expect("app");
                    let app = Arc::new(app);
                    match supervisor.start_root_adapter(Arc::clone(&app) as Arc<dyn Adapter>) {
                        Ok(handle) => StartAttempt {
                            result: app.wait_ready().await.map_err(|err| err.to_string()),
                            principals: vec![handle.principal],
                        },
                        Err(err) => StartAttempt { principals: Vec::new(), result: Err(err.to_string()) },
                    }
                })
            })
        };
        let failures = three_failures("wled", start, supervisor).await;
        assert_panics_are_plain_and_backed_off(&failures, starts.load(Ordering::SeqCst), &log.text());
    }

    /// Panics on purpose, outside any SDK runner.
    struct PanicsOnPurpose {
        manifest: AdapterManifest,
    }

    #[async_trait]
    impl Adapter for PanicsOnPurpose {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(&self, _ctx: AdapterContext, _shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
            tokio::time::sleep(Duration::from_millis(100)).await;
            panic!("a fault on purpose");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_adapter_of_its_own_that_panics_is_shown_not_working_logged_once_and_restarted() {
        let log = LogLines::default();
        let _logging = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(log.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .finish(),
        );
        let supervisor = Supervisor::new(EventBus::new("test"));
        let starts = Arc::new(AtomicUsize::new(0));
        let start: StartFn = {
            let supervisor = Arc::clone(&supervisor);
            let starts = Arc::clone(&starts);
            Arc::new(move |_id, _started| {
                let supervisor = Arc::clone(&supervisor);
                let starts = Arc::clone(&starts);
                Box::pin(async move {
                    starts.fetch_add(1, Ordering::SeqCst);
                    let mut manifest = DiesLater::new().manifest;
                    manifest.name = "panics-on-purpose".to_string();
                    let adapter = catch_panics(Arc::new(PanicsOnPurpose { manifest }));
                    match supervisor.start_root_adapter(adapter) {
                        Ok(handle) => StartAttempt { principals: vec![handle.principal], result: Ok(()) },
                        Err(err) => StartAttempt { principals: Vec::new(), result: Err(err.to_string()) },
                    }
                })
            })
        };
        let failures = three_failures("hue", start, supervisor).await;
        assert_panics_are_plain_and_backed_off(&failures, starts.load(Ordering::SeqCst), &log.text());
    }

    #[tokio::test]
    async fn a_refused_definition_reads_as_what_clashed() {
        // An integration built on the SDK whose definition another part of the hub defines
        // differently, started the way the hub starts one.
        let bus = EventBus::new("test");
        let name = SchemaName::parse("ble.advertisement@1").expect("name");
        bus.schemas()
            .register(Schema::new(name.clone(), serde_json::json!({"type": "object", "required": ["a"]})))
            .expect("the other version");
        let supervisor = Supervisor::new(Arc::clone(&bus));
        let app = Arc::new(
            totem_adapter_sdk::AdapterApp::builder("ble", "/ble")
                .expect("builder")
                .register_schema(Schema::new(name, serde_json::json!({"type": "object"})))
                .build()
                .expect("app"),
        );
        supervisor.start_root_adapter(catch_panics(Arc::clone(&app) as Arc<dyn Adapter>)).expect("starts");
        let raw = format!("adapter 'ble' failed: {}", app.wait_ready().await.expect_err("refused"));
        assert_eq!(
            plain_failure(&raw),
            "It cannot start: another part of the hub already defines ble.advertisement@1 messages differently. Update the hub so both come from the same version"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_integration_is_retried_with_backoff_and_never_escapes() {
        let bus = EventBus::new("test");
        let supervisor = Supervisor::new(bus);
        let (board_tx, mut board_rx) = watch::channel(StatusBoard::new());
        let (stop_tx, stop_rx) = watch::channel(false);
        let attempts = Arc::new(AtomicUsize::new(0));

        let task = tokio::spawn(supervise_integration(
            "hue",
            failing_start(Arc::clone(&attempts)),
            Arc::clone(&supervisor),
            board_tx,
            HealthInbox::default(),
            stop_rx,
        ));

        let status = board_rx
            .wait_for(|board| {
                board
                    .get("hue")
                    .is_some_and(|s| s.state == IntegrationState::Retrying)
            })
            .await
            .expect("board stays open")
            .get("hue")
            .cloned()
            .expect("hue is on the board");
        assert_eq!(status.name, "Philips Hue");
        assert_eq!(
            status.message.as_deref(),
            Some("Could not connect: nothing is answering at that address")
        );
        let retry_in = status.retry_at_ms.expect("retry time") - status.since_ms;
        assert!((4_900..=5_100).contains(&retry_in), "first retry after 5s, got {retry_in}ms");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // Paused time auto-advances through the 5s and 10s waits.
        tokio::time::sleep(Duration::from_secs(16)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        stop_tx.send(true).expect("task listens");
        task.await.expect("supervision task ends cleanly");
        assert_eq!(
            board_rx.borrow().get("hue").map(|s| s.state),
            Some(IntegrationState::Stopped)
        );
    }
}
