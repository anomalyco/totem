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
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::watch;
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, CoreError, EgressRule,
    Event, Grant, GrantEffect, GrantTarget, Origin, Path as WrathPath, PathGlob, PrincipalId,
    PrincipalKind, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor, ThingId,
};

use crate::integrations::{
    display_name, first_answer_within, human_duration, integration_health_named, named_failure,
    Backoff, IntegrationPhase, IntegrationStatus, BACKOFF_RESET_AFTER, INTEGRATION_STATUS_PREFIX,
    INTEGRATION_STATUS_SCHEMA,
};
use wrath_adapter_sdk::HealthReport;
use wrath_core::kernel::principal_is_or_descends_from;

/// The latest `adapter.health@1` each Adapter published, keyed by the Adapter's principal.
/// Filled by [`HealthWatcher`], read by [`supervise_integration`] while an integration runs.
pub type HealthInbox = watch::Sender<Arc<BTreeMap<PrincipalId, HealthReport>>>;

fn belongs_to(emitter: &PrincipalId, principals: &[PrincipalId]) -> bool {
    principals
        .iter()
        .any(|principal| principal_is_or_descends_from(emitter, principal))
}

fn reports_for(
    reports: &BTreeMap<PrincipalId, HealthReport>,
    principals: &[PrincipalId],
) -> Vec<HealthReport> {
    reports
        .iter()
        .filter(|(emitter, _)| belongs_to(emitter, principals))
        .map(|(_, report)| report.clone())
        .collect()
}

fn forget_health(inbox: &HealthInbox, principals: &[PrincipalId]) {
    inbox.send_modify(|reports| {
        Arc::make_mut(reports).retain(|emitter, _| !belongs_to(emitter, principals));
    });
}

/// Live status of every configured integration, keyed by id.
pub type StatusBoard = BTreeMap<String, IntegrationStatus>;

/// Outcome of one start attempt: the principals it managed to start, and whether it worked.
pub struct StartAttempt {
    /// Every Adapter principal the attempt started, even when it failed half way.
    pub principals: Vec<PrincipalId>,
    /// `Err` carries the raw error text; it is rephrased before anyone sees it.
    pub result: Result<(), String>,
    /// The names its devices were given, so its status names a device that does not answer.
    pub names: Arc<wrath_adapter_sdk::names::TypedNames>,
}

/// Boxed future returned by a [`StartFn`].
pub type StartFuture = Pin<Box<dyn Future<Output = StartAttempt> + Send>>;

/// Every principal an attempt has started so far, filled in while it runs, so an attempt
/// that is stopped or times out half way can still be cleaned up.
pub type StartedPrincipals = Arc<StdMutex<Vec<PrincipalId>>>;

/// Starts one integration by id, recording each principal it starts in the collector.
pub type StartFn = Arc<dyn Fn(&str, StartedPrincipals) -> StartFuture + Send + Sync>;

/// Upper bound for one start attempt, so a hung handshake becomes a retry.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Current Unix time in milliseconds.
pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Only wake watchers when the visible status changes.
pub(crate) fn update_board(board: &watch::Sender<StatusBoard>, id: &str, phase: &IntegrationPhase) -> bool {
    let now = now_ms();
    board.send_if_modified(|statuses| {
        if let Some(status) = statuses.get_mut(id) {
            if status.phase() == phase {
                return false;
            }
            status.transition(phase.clone(), now);
        } else {
            let mut status = IntegrationStatus::starting(id, now);
            status.transition(phase.clone(), now);
            statuses.insert(id.to_owned(), status);
        }
        true
    })
}

/// Every Adapter exit revokes its grants, even if it never reported health.
/// Subscribe before checking status. A revocation alone need not mean it exited.
async fn adapter_failure(supervisor: &Supervisor, principal: &PrincipalId) -> String {
    let mut epoch = supervisor.bus().grants().watch_epoch(principal);
    loop {
        match supervisor.status(principal) {
            Some(AdapterStatus::Failed { message }) => return message,
            Some(AdapterStatus::Stopped) | None => break,
            Some(AdapterStatus::Starting | AdapterStatus::Running) => {}
        }
        if epoch.changed().await.is_err() {
            break;
        }
    }
    "stopped unexpectedly".to_string()
}

fn stop_all(supervisor: &Supervisor, health: &HealthInbox, principals: &[PrincipalId]) {
    for principal in principals {
        supervisor.stop_adapter(principal);
    }
    forget_health(health, principals);
}

fn collected(started: &StartedPrincipals) -> Vec<PrincipalId> {
    started.lock().map(|list| list.clone()).unwrap_or_default()
}

/// Logs a change of a running integration's own health once, in plain words.
fn log_health(name: &str, phase: &IntegrationPhase, last_logged: &mut Option<String>) {
    match phase {
        IntegrationPhase::Running => {
            if last_logged.take().is_some() {
                tracing::info!("{name} is working again");
            } else {
                tracing::info!("{name} is working");
            }
        }
        IntegrationPhase::Retrying { message, .. } | IntegrationPhase::Degraded { message }
            if last_logged.as_ref() != Some(message) =>
        {
            if matches!(phase, IntegrationPhase::Retrying { .. }) {
                tracing::warn!("{name} is not working: {message}. It keeps trying on its own");
            } else {
                tracing::warn!("{name} is not fully working: {message}");
            }
            *last_logged = Some(message.clone());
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
    id: impl AsRef<str>,
    start: StartFn,
    supervisor: Arc<Supervisor>,
    board: watch::Sender<StatusBoard>,
    health: HealthInbox,
    mut shutdown: watch::Receiver<bool>,
) {
    let id = id.as_ref();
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
                    names: Arc::default(),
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
                let started = tokio::time::Instant::now();
                let mut updates = health.subscribe();
                let mut failures = FuturesUnordered::new();
                for principal in &attempt.principals {
                    failures.push(adapter_failure(&supervisor, principal));
                }
                let mut answer_by = first_answer_within(id).map(|within| started + within);
                let mut initial = true;
                let mut recovering = false;
                let failure = loop {
                    let reports = reports_for(&updates.borrow_and_update(), &attempt.principals);
                    // Keep a continuous retry due from the start of the outage.
                    // Moving its deadline on every report would republish the same fact.
                    let retry_now_ms = board.borrow().get(id)
                        .filter(|status| status.retry_at_ms().is_some())
                        .map_or_else(now_ms, |status| status.since_ms);
                    let phase = integration_health_named(
                        id,
                        &reports,
                        parts,
                        started.elapsed(),
                        &attempt.names,
                        retry_now_ms,
                    );
                    let changed = update_board(&board, id, &phase);
                    // A restart that fails again at once is the same outage. Wait
                    // for the backoff to reset before logging a stable recovery.
                    if initial && phase == IntegrationPhase::Running && last_logged.is_some() {
                        recovering = true;
                    } else if initial
                        || changed
                        || (recovering && started.elapsed() >= BACKOFF_RESET_AFTER)
                    {
                        log_health(name, &phase, &mut last_logged);
                        recovering = false;
                    }
                    initial = false;
                    tokio::select! {
                        _ = shutdown.changed() => break None,
                        Some(message) = failures.next() => break Some(message),
                        changed = updates.changed() => {
                            if changed.is_err() {
                                break None;
                            }
                        }
                        _ = tokio::time::sleep_until(answer_by.unwrap_or(started)),
                            if answer_by.is_some() => {
                            answer_by = None;
                        }
                        _ = tokio::time::sleep_until(started + BACKOFF_RESET_AFTER), if recovering => {}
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
        let fault = wrath_adapter_sdk::panic_detail(&raw_failure).map(str::to_string);
        let message = match fault {
            Some(_) => wrath_adapter_sdk::PANIC_REASON.to_string(),
            None => named_failure(id, &raw_failure, &attempt.names),
        };
        let delay = backoff.next_delay();
        let retry_at = now_ms().saturating_add(i64::try_from(delay.as_millis()).unwrap_or(0));
        update_board(
            &board,
            id,
            &IntegrationPhase::Retrying {
                message: message.clone(),
                retry_at_ms: retry_at,
            },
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

    update_board(&board, id, &IntegrationPhase::Stopped);
}

/// Wraps `adapter` so a panic in its task stops it as failed, with
/// [`wrath_adapter_sdk::PANIC_REASON`], instead of leaving it marked running with nothing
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
        wrath_adapter_sdk::catch_panic(self.inner.run(ctx, shutdown))
            .await
            .unwrap_or_else(|message| Err(wrath_adapter_sdk::panic_failure(&message)))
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
            name: "wrath-integration-health".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: WrathPath::new(Self::PRINCIPAL)?,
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
            wrath_core::RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(SchemaName::adapter_health()),
            )
            .with_retained(true),
            wrath_core::DeliveryClass::Latest { capacity: 256 },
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
                Ok(report) => self.inbox.send_modify(|reports| {
                    Arc::make_mut(reports).insert(event.emitter, report);
                }),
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
    published: watch::Sender<StatusBoard>,
}

impl IntegrationStatusAdapter {
    /// Principal the status publisher runs as.
    pub const PRINCIPAL: &'static str = "/adapters/integrations";

    /// Builds the publisher over `board`.
    pub fn new(board: watch::Receiver<StatusBoard>) -> Result<Self, CoreError> {
        let principal = PrincipalId::new(Self::PRINCIPAL)?;
        let owned_prefix = WrathPath::new(INTEGRATION_STATUS_PREFIX)?;
        let schema = status_schema_name()?;
        let bus_path = WrathPath::new("/system/bus")?;
        let glob = PathGlob::new(format!("{INTEGRATION_STATUS_PREFIX}/**"))?;
        let manifest = AdapterManifest {
            name: "wrath-integration-status".to_string(),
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
            published: watch::Sender::new(StatusBoard::new()),
        })
    }

    /// Ids whose status Thing is currently mounted, updated after each publish, so the hub
    /// can wait for a removed integration's status to be gone.
    pub fn mounted_watcher(&self) -> watch::Receiver<std::collections::BTreeSet<String>> {
        self.mounted.subscribe()
    }

    /// Board snapshot already emitted as retained `integration.status@1` facts on the bus.
    pub fn published_watcher(&self) -> watch::Receiver<StatusBoard> {
        self.published.subscribe()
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

fn mount_status_thing(ctx: &AdapterContext, path: &WrathPath) -> Result<ThingId, CoreError> {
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
        let mut things: BTreeMap<String, (ThingId, WrathPath)> = BTreeMap::new();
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
                let path = WrathPath::new(format!("{INTEGRATION_STATUS_PREFIX}/{id}"))?;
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
            self.published.send_if_modified(|seen| {
                if *seen == published {
                    false
                } else {
                    *seen = published.clone();
                    true
                }
            });

            tokio::select! {
                changed = board.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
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
    use crate::integrations::{plain_failure, IntegrationState};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use wrath_core::EventBus;

    #[test]
    fn stopping_one_integration_only_forgets_its_own_health_subtree() {
        let id = |name| PrincipalId::new(format!("/adapters/{name}")).unwrap();
        let inbox = HealthInbox::new(Arc::new(BTreeMap::from([
            (id("one"), HealthReport::running("one")),
            (id("one/child"), HealthReport::running("child")),
            (id("one-more"), HealthReport::running("other")),
        ])));
        let snapshot = inbox.borrow().clone();
        assert_eq!(reports_for(&snapshot, &[id("one")]).len(), 2);
        forget_health(&inbox.clone(), &[id("one")]);
        assert_eq!(snapshot.len(), 3);
        assert!(reports_for(&inbox.borrow(), &[id("one")]).is_empty());
        assert_eq!(reports_for(&inbox.borrow(), &[id("one-more")]), [HealthReport::running("other")]);
    }

    #[test]
    fn named_devices_report_failures_and_recover_in_either_order() {
        let ids = ["ev-kitchen", "ev-porch-light"];
        let principals = ids.map(|id| PrincipalId::new(format!("/adapters/{id}")).unwrap());
        let labels = ["Kitchen", "Porch light"];
        let names = wrath_adapter_sdk::names::TypedNames::new([
            ("kitchen".into(), labels[0].into()),
            ("porch-light".into(), labels[1].into()),
        ]);
        for first in [0, 1] {
            for recovered in [0, 1] {
                let inbox = HealthInbox::new(Arc::new(BTreeMap::new()));
                let update = |i: usize, report| {
                    inbox.send_modify(|reports| {
                        Arc::make_mut(reports).insert(principals[i].clone(), report);
                    });
                    integration_health_named(
                        "ev", &reports_for(&inbox.borrow(), &principals), 2, Duration::ZERO, &names, 1,
                    )
                };
                let down = |i: usize| HealthReport::disconnected(ids[i], "Connection refused").with_retry_at_ms(42);
                assert_eq!(update(first, down(first)), IntegrationPhase::Starting);
                let phase = update(1 - first, down(1 - first));
                assert_eq!((phase.state(), phase.retry_at_ms()), (IntegrationState::Retrying, Some(42)));
                assert!(phase.message().unwrap().starts_with("Kitchen and Porch light are not answering:"));
                let last = 1 - recovered;
                let phase = update(recovered, HealthReport::running(ids[recovered]));
                assert_eq!((phase.state(), phase.retry_at_ms()), (IntegrationState::Running, None));
                assert!(phase.message().unwrap().starts_with(&format!("{} is not answering:", labels[last])));
                assert_eq!(update(last, HealthReport::running(ids[last])), IntegrationPhase::Running);
            }
        }
    }

    fn failing_start(attempts: Arc<AtomicUsize>) -> StartFn {
        Arc::new(move |_id, _started| {
            let attempts = Arc::clone(&attempts);
            Box::pin(async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                StartAttempt {
                    principals: Vec::new(),
                    result: Err("adapter 'hue' failed: I/O: Connection refused".to_string()),
                    names: Arc::default(),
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
                    owned_prefix: WrathPath::new("/adapters/dies-later").expect("prefix"),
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
                            names: Arc::default(),
                        },
                        Err(err) => StartAttempt {
                            principals: Vec::new(),
                            result: Err(err.to_string()),
                            names: Arc::default(),
                        },
                    }
                })
            })
        };
        // An integration that reaches nothing: working once started, so the test is about dying.
        let task = tokio::spawn(supervise_integration(
            "helpers",
            start,
            Arc::clone(&supervisor),
            board_tx,
            HealthInbox::new(Arc::default()),
            stop_rx,
        ));

        let state_of = |board: &StatusBoard| board.get("helpers").map(IntegrationStatus::state);
        board_rx
            .wait_for(|board| state_of(board) == Some(IntegrationState::Running))
            .await
            .expect("running");
        let retrying = board_rx
            .wait_for(|board| state_of(board) == Some(IntegrationState::Retrying))
            .await
            .expect("retrying")
            .get("helpers")
            .cloned()
            .expect("status");
        assert_eq!(
            retrying.message(),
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

    #[tokio::test(start_paused = true)]
    async fn the_first_health_report_reaches_the_board_without_a_poll_delay() {
        let supervisor = Supervisor::new(EventBus::new("test"));
        let adapter = RunsUntilStopped { manifest: DiesLater::new().manifest };
        let principal = supervisor.start_root_adapter(Arc::new(adapter)).unwrap().principal;
        let emitter = principal.clone();
        let start: StartFn = Arc::new(move |_, _| {
            Box::pin(std::future::ready(StartAttempt {
                principals: vec![principal.clone()],
                result: Ok(()),
                names: Arc::default(),
            }))
        });
        let health = HealthInbox::new(Arc::default());
        let (board_tx, mut board) = watch::channel(StatusBoard::new());
        let (stop, shutdown) = watch::channel(false);
        let task = tokio::spawn(supervise_integration(
            "hue", start, supervisor, board_tx, health.clone(), shutdown,
        ));
        board.changed().await.unwrap();
        assert_eq!(board.borrow()["hue"].state(), IntegrationState::Starting);
        tokio::time::sleep(Duration::from_millis(50)).await;
        health.send_modify(|reports| {
            Arc::make_mut(reports).insert(emitter, HealthReport::running("hue"));
        });
        tokio::time::timeout(Duration::from_millis(150), board.changed())
            .await
            .expect("health wakes the supervisor")
            .unwrap();
        assert_eq!(board.borrow()["hue"].state(), IntegrationState::Running);
        stop.send(true).unwrap();
        task.await.unwrap();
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
                    manifest.owned_prefix = WrathPath::new(principal.as_str()).expect("prefix");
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
                        names: Arc::default(),
                    }
                })
            })
        };
        let task = tokio::spawn(supervise_integration(
            "sun",
            start,
            Arc::clone(&supervisor),
            board_tx,
            HealthInbox::new(Arc::default()),
            stop_rx,
        ));
        board_rx
            .wait_for(|board| board.get("sun").map(IntegrationStatus::state) == Some(IntegrationState::Running))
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
            board_rx.borrow().get("sun").map(IntegrationStatus::state),
            Some(IntegrationState::Stopped)
        );
    }

    // The tests that count what a panicking integration logs live in
    // `tests/panicking_integrations.rs`: they need a test binary of their own (see there).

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
            wrath_adapter_sdk::AdapterApp::builder("ble", "/ble")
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
            HealthInbox::new(Arc::default()),
            stop_rx,
        ));

        let status = board_rx
            .wait_for(|board| {
                board
                    .get("hue")
                    .is_some_and(|s| s.state() == IntegrationState::Retrying)
            })
            .await
            .expect("board stays open")
            .get("hue")
            .cloned()
            .expect("hue is on the board");
        assert_eq!(status.name, "Philips Hue");
        assert_eq!(
            status.message(),
            Some("Could not connect: nothing is answering at that address")
        );
        let retry_in = status.retry_at_ms().expect("retry time") - status.since_ms;
        assert!((4_900..=5_100).contains(&retry_in), "first retry after 5s, got {retry_in}ms");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // Paused time auto-advances through the 5s and 10s waits.
        tokio::time::sleep(Duration::from_secs(16)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        stop_tx.send(true).expect("task listens");
        task.await.expect("supervision task ends cleanly");
        assert_eq!(
            board_rx.borrow().get("hue").map(IntegrationStatus::state),
            Some(IntegrationState::Stopped)
        );
    }
}
