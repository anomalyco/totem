//! An integration that panics is shown not working, logged once and restarted.
//!
//! These tests count the lines the hub logs, through a subscriber each test installs for its
//! own thread. They live in a test binary of their own, where every test installs its
//! subscriber before any hub code runs, because `tracing` caches whether a log line is wanted
//! the first time any thread reaches it. In a binary shared with tests that log nothing, one
//! of those could reach the supervisor's "stopped working" line first, while no subscriber
//! was installed anywhere, and have it cached as unwanted at the moment this test installs
//! its own: the line then never reached this test's log, and the test failed now and then.
//! Here no thread reaches a log line before its own subscriber is in place.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, EgressRule, EventBus, Path as TotemPath,
    PrincipalId, PrincipalKind, SandboxCapability, SubscriberClass, Supervisor,
};
use totem_daemon::integrations::{reads_internal, IntegrationState, IntegrationStatus};
use totem_daemon::supervise::{
    catch_panics, supervise_integration, HealthInbox, StartAttempt, StartFn, StatusBoard,
};

/// Collects what the hub logs, so a test can count the lines a failure wrote.
#[derive(Clone, Default)]
struct LogLines(Arc<Mutex<Vec<u8>>>);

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

    /// Installs a subscriber writing here, for this thread, until the guard is dropped.
    fn install(&self) -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(self.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .finish(),
        )
    }
}

/// Supervises `id`, started by `start`, until it has been restarted twice, and returns the
/// three times it was seen not working.
async fn three_failures(
    id: &'static str,
    start: StartFn,
    supervisor: Arc<Supervisor>,
) -> Vec<IntegrationStatus> {
    let (board_tx, mut board_rx) = watch::channel(StatusBoard::new());
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(supervise_integration(
        id,
        start,
        supervisor,
        board_tx,
        HealthInbox::new(Arc::default()),
        stop_rx,
    ));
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

fn assert_panics_are_plain_and_backed_off(
    failures: &[IntegrationStatus],
    starts: usize,
    log: &str,
) {
    for failure in failures {
        let message = failure.message.as_deref().expect("a reason");
        assert_eq!(message, totem_adapter_sdk::PANIC_REASON);
        assert!(!reads_internal(message), "{message}");
        assert!(
            !message.contains("on purpose"),
            "the panic's own words stay in the log: {message}"
        );
    }
    let delays: Vec<i64> = failures
        .iter()
        .map(|failure| {
            (failure.retry_at_ms.expect("a retry time") - failure.since_ms + 500) / 1000
        })
        .collect();
    assert_eq!(delays, [5, 10, 20], "the usual backoff");
    assert!(
        starts >= 3,
        "restarted after each failure, started {starts} times"
    );
    assert_eq!(
        log.matches("stopped working").count(),
        1,
        "logged once:\n{log}"
    );
    assert_eq!(
        log.matches("on purpose").count(),
        1,
        "the panic's own words logged once:\n{log}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_integration_that_panics_is_shown_not_working_logged_once_and_restarted() {
    let log = LogLines::default();
    let _logging = log.install();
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
                let app = totem_adapter_sdk::AdapterApp::builder(
                    "panics-on-purpose",
                    "/panics-on-purpose",
                )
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
                        names: Default::default(),
                        principals: vec![handle.principal],
                    },
                    Err(err) => StartAttempt {
                        principals: Vec::new(),
                        result: Err(err.to_string()),
                        names: Default::default(),
                    },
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

impl PanicsOnPurpose {
    fn new() -> Self {
        let principal = PrincipalId::new("/adapters/panics-on-purpose").expect("principal");
        Self {
            manifest: AdapterManifest {
                name: "panics-on-purpose".to_string(),
                version: "0.0.0".to_string(),
                principal,
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: TotemPath::new("/adapters/panics-on-purpose").expect("prefix"),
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
impl Adapter for PanicsOnPurpose {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        _ctx: AdapterContext,
        _shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        panic!("a fault on purpose");
    }
}

#[tokio::test(start_paused = true)]
async fn an_adapter_of_its_own_that_panics_is_shown_not_working_logged_once_and_restarted() {
    let log = LogLines::default();
    let _logging = log.install();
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
                let adapter = catch_panics(Arc::new(PanicsOnPurpose::new()));
                match supervisor.start_root_adapter(adapter) {
                    Ok(handle) => StartAttempt {
                        principals: vec![handle.principal],
                        result: Ok(()),
                        names: Default::default(),
                    },
                    Err(err) => StartAttempt {
                        principals: Vec::new(),
                        result: Err(err.to_string()),
                        names: Default::default(),
                    },
                }
            })
        })
    };
    let failures = three_failures("hue", start, supervisor).await;
    assert_panics_are_plain_and_backed_off(&failures, starts.load(Ordering::SeqCst), &log.text());
}
