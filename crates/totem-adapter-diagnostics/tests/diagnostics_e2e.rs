//! End-to-end integration tests for `totem-adapter-diagnostics`.
//!
//! Every test boots a real hardened `totem-core` bus through the SDK `TestHarness`, mounts the
//! adapter as an ordinary `totem_adapter_sdk::AdapterApp` and drives it only through bus events:
//! foreign facts on `/test/...` Things and `diagnostics.export.request@1` requests on the
//! adapter's own system Thing.
//!
//! What these tests prove, end to end:
//!
//! 1. a tracked Thing publishes `online` on its first observation, degrades `online` -> `stale` ->
//!    `offline` and publishes `online` again once a fresh fact recovers it: every transition is a
//!    real `device.health@1` fact, published exactly once;
//! 2. the adapter never tracks itself (its own Things are never health subjects);
//! 3. `system.health@1` is a retained fact on `SYSTEM_THING_PATH` with consistent counters;
//! 4. a redacted export never carries any planted secret from an event payload;
//! 5. export options shape the subject rows (`include_subjects`, `max_subjects`);
//! 6. two back-to-back exports are identical apart from their volatile, time-derived fields;
//! 7. the bundle size cap fails closed with `adapter.error@1` / `bundle_too_large`;
//! 8. secret-shaped text that *does* reach the exporter - Thing paths carrying an IPv4 literal,
//!    an API-key-shaped segment and twenty concatenated access key ids - never survives on the
//!    wire, and the wire payload is the document the fail-closed gate actually checked;
//! 9. `device.health@1` is not retained (one Thing cannot retain one fact per subject) while
//!    `system.health@1` stays retained;
//! 10. facts of an `ephemeral` schema are never tracked, never counted and never exported.
//!
//! Timing rules: nothing here sleeps for a state transition. Every wait is an event await with a
//! multi-second timeout, so the tests never depend on wall-clock ordering. Each test owns a
//! unique temporary directory that is removed on drop; the adapter is a pure in-memory observer,
//! so the directory must still be empty when the test ends.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use totem_adapter_diagnostics::{
    build_diagnostics_app, contains_secret_like, device_health_name,
    diagnostics_export_request_name, system_health_name, DeviceHealth, DiagnosticsConfig,
    DiagnosticsExportResponse, HealthState, LivenessPolicy, SystemHealth, DEFAULT_OWNED_PREFIX,
    HEALTH_THING_PATH, SYSTEM_THING_PATH,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::testing::TestHarness;
use totem_core::{
    DeliveryClass, Event, EventKind, GrantTarget, Path, PrincipalId, Route, RouteFilter, Schema,
    SchemaName, SchemaPattern, SubscriberClass,
};

/// Neutral foreign Thing paths used as fixtures.
const SUBJECT_A: &str = "/test/thing-a";
const SUBJECT_B: &str = "/test/thing-b";
const SUBJECT_C: &str = "/test/thing-c";
const SUBJECT_D: &str = "/test/thing-d";
const SUBJECT_E: &str = "/test/thing-e";
const SUBJECT_F: &str = "/test/thing-f";

/// Generous timeout for every event await.
const AWAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Window used when collecting facts for "this must never happen" assertions.
const SETTLE_WINDOW: Duration = Duration::from_secs(2);

/// Obviously-fake planted credentials. Every value is a synthetic test fixture.
const FAKE_BEARER: &str = "Bearer t3stB3ar3rT0k3n0123456789abcdef";
const FAKE_API_KEY: &str = "sk-t3st0000000000000000000000fake";
const FAKE_JWT: &str =
    "eyJ0ZXN0LWhlYWRlci10ZXN0.eyJ0ZXN0LXBheWxvYWQtdGVzdA.c2lnbmF0dXJlLXRlc3QtMDAw";
const FAKE_URL_USER: &str = "test-user";
const FAKE_URL_PASS: &str = "test-pass-0000";
const FAKE_PEM_BODY: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTQ=";
const FAKE_IPV4: &str = "192.0.2.10";
const FAKE_QUERY_TOKEN: &str = "t3stQu3ryT0k3n";

/// Substrings that must never appear in an exported bundle or on the wire.
const PLANTED_FRAGMENTS: [&str; 9] = [
    "t3stB3ar3rT0k3n0123456789abcdef",
    FAKE_API_KEY,
    FAKE_JWT,
    FAKE_URL_USER,
    FAKE_URL_PASS,
    "BEGIN RSA PRIVATE KEY",
    FAKE_PEM_BODY,
    FAKE_IPV4,
    FAKE_QUERY_TOKEN,
];

/// Lowercase shapes that must not appear anywhere in an exported bundle.
///
/// None of these is a legitimate bundle token: the redaction report's own pattern list uses
/// "API key prefixes" and "authorization scheme credentials", never these spellings.
const SECRET_SHAPED_NEEDLES: [&str; 14] = [
    "bearer",
    "sk-",
    "ghp_",
    "eyj",
    "passphrase",
    "password",
    "api_key",
    "apikey",
    "private_key",
    "token=",
    "-----begin",
    "http://",
    "https://",
    "192.0.2.",
];

/// A documentation-range IPv4 literal used as a Thing path segment.
const PATH_IPV4: &str = "192.0.2.99";

/// A synthetic access key id, used concatenated to build a hostile path segment.
const ACCESS_KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";

/// Thing path whose segment is an IPv4 literal.
const SECRET_PATH_IPV4: &str = "/test/192.0.2.99/thing-ipv4";

/// Thing path whose segment is shaped like a well-known API key.
const SECRET_PATH_API_KEY: &str = "/test/sk-t3st0000000000000000000000fake/thing-key";

/// Number of concatenated access key ids in the hostile path segment.
///
/// Twenty is deliberately more than one bounded redaction pass can consume in a single
/// left-to-right sweep of a word-boundary-anchored pattern.
const ACCESS_KEY_ID_RUN: usize = 20;

/// Thing path whose segment is `ACCESS_KEY_ID_RUN` concatenated access key ids.
fn secret_path_access_key_ids() -> String {
    format!(
        "/test/{}/thing-ids",
        ACCESS_KEY_ID.repeat(ACCESS_KEY_ID_RUN)
    )
}

/// Fragments planted in Thing paths, which the exporter does read, and which must never survive
/// on the wire.
const PATH_PLANTED_FRAGMENTS: [&str; 3] = [PATH_IPV4, FAKE_API_KEY, ACCESS_KEY_ID];

/// Per-process counter making temporary directory names unique inside one run.
static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique temporary directory owned by exactly one test, removed on drop.
struct TestDir {
    path: PathBuf,
}

impl TestDir {
    /// Creates a fresh, uniquely named directory under [`std::env::temp_dir`].
    ///
    /// The `uuid` crate is not a dependency of `totem-adapter-diagnostics`, so uniqueness comes
    /// from the process id, the wall clock in nanoseconds and a per-process counter.
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let ordinal = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "totem-diagnostics-{label}-{}-{nanos}-{ordinal}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("temporary directory is created");
        Self { path }
    }

    /// Asserts nothing was written into the directory.
    ///
    /// The diagnostics adapter declares no storage capability and keeps all state in memory, so
    /// a non-empty directory would mean it touched the filesystem.
    fn assert_untouched(&self) {
        let entries: Vec<_> = fs::read_dir(&self.path)
            .expect("temporary directory is readable")
            .collect();
        assert!(
            entries.is_empty(),
            "the diagnostics adapter must not write to disk, found {} entries",
            entries.len()
        );
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Short, deterministic liveness policy (stale after 50 ms, offline after 150 ms).
fn fast_policy() -> LivenessPolicy {
    LivenessPolicy::for_tests()
}

/// Fast policy plus a 20 ms evaluate loop that republishes `system.health@1` every tick.
fn fast_config() -> DiagnosticsConfig {
    DiagnosticsConfig::new(fast_policy())
        .with_evaluate_interval_ms(20)
        .with_system_health_every_ticks(1)
}

/// Policy whose thresholds are far beyond any test's lifetime.
///
/// A subject observed under this policy stays `online` with `missed_intervals == 0` for the whole
/// test, which is what makes bundle comparisons independent of how long a test takes.
fn stable_policy() -> LivenessPolicy {
    LivenessPolicy {
        stale_after_ms: 600_000,
        offline_after_ms: 1_200_000,
        expected_interval_ms: Some(600_000),
        max_tracked: 64,
    }
}

/// [`stable_policy`] behind a fast evaluate loop.
fn stable_config() -> DiagnosticsConfig {
    DiagnosticsConfig::new(stable_policy())
        .with_evaluate_interval_ms(20)
        .with_system_health_every_ticks(1)
}

/// Policy used by the transition test.
///
/// The thresholds are wide enough that a freshly observed subject is always published as `online`
/// before it can degrade, and short enough that `stale` and `offline` still arrive inside the
/// awaits below. `expected_interval_ms` is 100 ms, so a subject classified `online` can never
/// report more than three missed intervals.
fn transition_policy() -> LivenessPolicy {
    LivenessPolicy {
        stale_after_ms: 400,
        offline_after_ms: 900,
        expected_interval_ms: Some(100),
        max_tracked: 64,
    }
}

/// [`transition_policy`] behind a fast evaluate loop.
fn transition_config() -> DiagnosticsConfig {
    DiagnosticsConfig::new(transition_policy())
        .with_evaluate_interval_ms(20)
        .with_system_health_every_ticks(1)
}

/// Returns the time left until `deadline`, panicking with `what` when it has passed.
fn remaining(deadline: Instant, what: &str) -> Duration {
    deadline
        .checked_duration_since(Instant::now())
        .unwrap_or_else(|| panic!("timed out waiting for {what}"))
}

/// Emits a `switch@1` fact as root and returns the very event the bus dispatched.
///
/// The event is matched by id, so a fact left in the harness buffer by an earlier emit can never
/// be mistaken for this one, and the returned timestamp is exactly what the adapter observed.
async fn emit_fact_observed(harness: &TestHarness, path: &str, payload: Value) -> Event {
    let event_id = harness
        .emit(path, schemas::switch(), payload)
        .expect("foreign fact is accepted");
    let deadline = Instant::now() + AWAIT_TIMEOUT;
    loop {
        let event = harness
            .next_fact_matching(path, schemas::switch(), remaining(deadline, "the emitted fact"))
            .await
            .expect("the emitted fact is observable");
        if event.id == event_id {
            return event;
        }
    }
}

/// Deserializes a `device.health@1` payload.
fn parse_device_health(event: &Event) -> DeviceHealth {
    serde_json::from_value(event.payload.clone())
        .expect("device.health@1 payload is a DeviceHealth")
}

/// Deserializes a `system.health@1` payload.
fn parse_system_health(event: &Event) -> SystemHealth {
    serde_json::from_value(event.payload.clone())
        .expect("system.health@1 payload is a SystemHealth")
}

/// Awaits the next `device.health@1` fact for `subject` in `state`, skipping other facts.
async fn next_health_fact(
    harness: &TestHarness,
    subject: &str,
    state: HealthState,
    timeout: Duration,
) -> DeviceHealth {
    let deadline = Instant::now() + timeout;
    loop {
        let event = harness
            .next_fact_matching(
                HEALTH_THING_PATH,
                device_health_name(),
                remaining(deadline, "a device.health@1 fact"),
            )
            .await
            .unwrap_or_else(|err| panic!("no device.health@1 for {subject} in {state:?}: {err}"));
        let health = parse_device_health(&event);
        if health.subject_path == subject && health.state == state {
            return health;
        }
    }
}

/// Awaits a `system.health@1` fact reporting the single tracked subject as `online`.
///
/// Every fact read on the way must keep its counters consistent (`online + stale + offline`
/// equals `tracked_subjects`); nothing is emitted from here, so the subject's `observed_events`
/// stays exactly what the test emitted.
async fn wait_for_single_subject_online(harness: &TestHarness, timeout: Duration) -> SystemHealth {
    let deadline = Instant::now() + timeout;
    loop {
        let event = harness
            .next_fact_matching(
                SYSTEM_THING_PATH,
                system_health_name(),
                remaining(deadline, "a system.health@1 fact"),
            )
            .await
            .unwrap_or_else(|err| panic!("no system.health@1 fact: {err}"));
        let system = parse_system_health(&event);
        assert_eq!(
            system.online + system.stale + system.offline,
            system.tracked_subjects,
            "the aggregate counters must always add up: {}",
            event.payload
        );
        if system.tracked_subjects == 1 && system.online == 1 {
            return system;
        }
    }
}

/// Collects every fact matching `(path, schema)` for `window`, then stops.
async fn collect_facts(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    window: Duration,
) -> Vec<Event> {
    let deadline = Instant::now() + window;
    let mut collected = Vec::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        if left.is_zero() {
            break;
        }
        match harness
            .next_fact_matching(path, schema.clone(), left)
            .await
        {
            Ok(event) => collected.push(event),
            Err(_) => break,
        }
    }
    collected
}

/// Awaits a `system.health@1` fact reporting exactly `expected` tracked subjects.
///
/// This doubles as a deterministic barrier: once the tracker reports `expected` subjects, every
/// fact emitted before the barrier has already been observed by the adapter.
async fn wait_for_tracked_subjects(
    harness: &TestHarness,
    expected: usize,
    timeout: Duration,
) -> SystemHealth {
    let deadline = Instant::now() + timeout;
    loop {
        let event = harness
            .next_fact_matching(
                SYSTEM_THING_PATH,
                system_health_name(),
                remaining(deadline, "a system.health@1 fact"),
            )
            .await
            .unwrap_or_else(|err| {
                panic!("no system.health@1 reporting {expected} tracked subjects: {err}")
            });
        let health = parse_system_health(&event);
        if health.tracked_subjects == expected {
            return health;
        }
    }
}

/// Sends a `diagnostics.export.request@1` request on the system Thing and returns the response.
async fn export(harness: &TestHarness, request: Value) -> Event {
    harness
        .request(
            SYSTEM_THING_PATH,
            diagnostics_export_request_name(),
            request,
        )
        .await
        .expect("export request is answered")
}

/// Asserts `event` is a successful export response and returns its typed payload.
fn parse_export_response(event: &Event) -> DiagnosticsExportResponse {
    assert!(
        matches!(event.kind, EventKind::Response { .. }),
        "expected a correlated response, got {:?}",
        event.kind
    );
    assert_eq!(event.schema, diagnostics_export_request_name());
    let parsed: DiagnosticsExportResponse = serde_json::from_value(event.payload.clone())
        .expect("response payload is a DiagnosticsExportResponse");
    assert!(parsed.ok, "export must succeed, got {}", event.payload);
    parsed
}

/// Sends an export request that is expected to succeed.
async fn export_ok(harness: &TestHarness, request: Value) -> (Event, DiagnosticsExportResponse) {
    let event = export(harness, request).await;
    let parsed = parse_export_response(&event);
    (event, parsed)
}

/// A payload carrying every planted fake secret, emitted on a tracked Thing.
fn planted_payload() -> Value {
    json!({
        "on": true,
        "authorization": FAKE_BEARER,
        "api_key": FAKE_API_KEY,
        "jwt": FAKE_JWT,
        "endpoint": format!("https://{FAKE_URL_USER}:{FAKE_URL_PASS}@example.test/v1"),
        "private_key": format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{FAKE_PEM_BODY}\n-----END RSA PRIVATE KEY-----"
        ),
        "peer": FAKE_IPV4,
        "query": format!("?token={FAKE_QUERY_TOKEN}&page=2"),
    })
}

/// Asserts `text` holds no secret-shaped value of any kind.
fn assert_no_secret_shaped_values(text: &str, what: &str) {
    let lowered = text.to_lowercase();
    for needle in SECRET_SHAPED_NEEDLES {
        assert!(
            !lowered.contains(needle),
            "{what} must not contain the secret-shaped value {needle:?}: {text}"
        );
    }
}

/// Removes the fields that are inherently derived from the moment an export ran.
///
/// `generated_at`, `system.evaluated_at`, `system.uptime_ms`, `system.observed_events` and the
/// whole `bus` telemetry block are stamped from the live clock and from the adapter's own bus
/// traffic (the export request and its response are themselves observed events), so they can
/// never be equal between two live requests. Everything else must be identical.
fn strip_volatile_fields(bundle: &mut Value) {
    let Some(object) = bundle.as_object_mut() else {
        panic!("a serialized bundle is a JSON object");
    };
    object.remove("generated_at");
    object.remove("bus");
    if let Some(system) = object.get_mut("system").and_then(Value::as_object_mut) {
        system.remove("evaluated_at");
        system.remove("uptime_ms");
        system.remove("observed_events");
    }
}

/// Mounts the diagnostics app and waits for readiness.
async fn mount(harness: &TestHarness, config: DiagnosticsConfig) {
    let app = build_diagnostics_app(config).expect("diagnostics app builds");
    harness
        .mount_app(Arc::clone(&app))
        .await
        .expect("diagnostics adapter becomes ready");
}

/// Registers a foreign Thing that emits `switch@1` facts.
fn register_foreign_thing(harness: &TestHarness, path: &str) {
    harness
        .register_thing(path, vec![schemas::switch()], Vec::new())
        .expect("foreign thing mounts");
}

#[tokio::test]
async fn liveness_publishes_every_state_transition_including_the_recovery() {
    let dir = TestDir::new("liveness");
    let harness = TestHarness::new();
    mount(&harness, transition_config()).await;

    let thing_id = harness
        .register_thing(SUBJECT_A, vec![schemas::switch()], Vec::new())
        .expect("foreign thing mounts");

    let emitted = emit_fact_observed(&harness, SUBJECT_A, json!({ "on": true })).await;

    // 0. online: the very first observation of a subject is published, as a real
    //    `device.health@1` fact with state `online`.
    let online = next_health_fact(&harness, SUBJECT_A, HealthState::Online, AWAIT_TIMEOUT).await;
    assert_eq!(online.subject_path, SUBJECT_A);
    assert_eq!(online.subject_thing_id, thing_id.to_string());
    assert_eq!(online.last_schema.as_deref(), Some(schemas::switch().as_str()));
    assert_eq!(online.last_seen, emitted.timestamp);
    assert_eq!(online.observed_events, 1);
    assert!(
        online.missed_intervals <= 3,
        "an online subject cannot have missed four 100 ms intervals, got {}",
        online.missed_intervals
    );

    // 1. stale: with no new fact, the subject is reported stale once `stale_after_ms` elapsed.
    let stale = next_health_fact(&harness, SUBJECT_A, HealthState::Stale, AWAIT_TIMEOUT).await;
    assert_eq!(stale.subject_path, SUBJECT_A);
    assert_eq!(stale.subject_thing_id, thing_id.to_string());
    assert_eq!(stale.last_schema.as_deref(), Some(schemas::switch().as_str()));
    assert!(stale.missed_intervals >= 1, "got {}", stale.missed_intervals);
    assert!(
        stale.last_seen <= emitted.timestamp,
        "last_seen must never move past the last emitted fact"
    );
    assert_eq!(stale.last_seen, emitted.timestamp);
    assert_eq!(stale.observed_events, 1);

    // 2. offline: past `offline_after_ms`, and the missed-interval count has grown.
    let offline = next_health_fact(&harness, SUBJECT_A, HealthState::Offline, AWAIT_TIMEOUT).await;
    assert_eq!(offline.subject_thing_id, thing_id.to_string());
    assert!(
        offline.missed_intervals > stale.missed_intervals,
        "offline missed {} must exceed stale missed {}",
        offline.missed_intervals,
        stale.missed_intervals
    );
    assert_eq!(offline.last_seen, emitted.timestamp);

    // 3. recovery: a fresh fact brings the subject back, and the `offline` -> `online` transition
    //    is published as a real `device.health@1` fact carrying the new `last_seen` and a higher
    //    per-subject event count.
    let recovered = emit_fact_observed(&harness, SUBJECT_A, json!({ "on": false })).await;
    let back = next_health_fact(&harness, SUBJECT_A, HealthState::Online, AWAIT_TIMEOUT).await;
    assert_eq!(back.subject_path, SUBJECT_A);
    assert_eq!(back.subject_thing_id, thing_id.to_string());
    assert_eq!(back.last_seen, recovered.timestamp);
    assert_eq!(back.last_schema.as_deref(), Some(schemas::switch().as_str()));
    assert_eq!(back.observed_events, 2);
    assert!(
        back.observed_events > offline.observed_events,
        "observed_events must grow: {} then {}",
        offline.observed_events,
        back.observed_events
    );
    assert!(
        back.missed_intervals <= 3,
        "an online subject cannot have missed four 100 ms intervals, got {}",
        back.missed_intervals
    );

    // The aggregate agrees: one tracked subject, counted `online` again, with consistent
    // counters on every `system.health@1` fact read on the way.
    let system = wait_for_single_subject_online(&harness, AWAIT_TIMEOUT).await;
    assert_eq!(system.tracked_subjects, 1);
    assert_eq!(system.online, 1);
    assert_eq!(system.stale + system.offline, 0);

    dir.assert_untouched();
    harness.shutdown();
}

#[tokio::test]
async fn adapter_never_tracks_its_own_things() {
    let dir = TestDir::new("self-tracking");
    let harness = TestHarness::new();
    mount(&harness, fast_config()).await;
    register_foreign_thing(&harness, SUBJECT_A);
    let _emitted = emit_fact_observed(&harness, SUBJECT_A, json!({ "on": true })).await;

    // The adapter publishes its own facts on its own prefix the whole time.
    let health_facts = collect_facts(
        &harness,
        HEALTH_THING_PATH,
        device_health_name(),
        SETTLE_WINDOW,
    )
    .await;
    assert!(
        !health_facts.is_empty(),
        "expected at least one device.health@1 fact during the window"
    );
    for event in &health_facts {
        let health = parse_device_health(event);
        assert!(
            !health.subject_path.starts_with(DEFAULT_OWNED_PREFIX),
            "the adapter must never report its own Thing {} as a subject",
            health.subject_path
        );
        assert_eq!(health.subject_path, SUBJECT_A);
    }

    // Its own Things are not counted as subjects either: only the one foreign Thing is tracked.
    let system_facts = collect_facts(
        &harness,
        SYSTEM_THING_PATH,
        system_health_name(),
        SETTLE_WINDOW,
    )
    .await;
    assert!(
        !system_facts.is_empty(),
        "expected system.health@1 facts during the window"
    );
    let mut saw_tracked = false;
    for event in &system_facts {
        let system = parse_system_health(event);
        assert!(
            system.tracked_subjects <= 1,
            "the adapter must not track itself, reported {} subjects",
            system.tracked_subjects
        );
        assert_eq!(
            system.online + system.stale + system.offline,
            system.tracked_subjects
        );
        saw_tracked |= system.tracked_subjects == 1;
    }
    assert!(saw_tracked, "the one foreign Thing must be tracked");

    dir.assert_untouched();
    harness.shutdown();
}

#[tokio::test]
async fn system_health_is_a_retained_fact_with_consistent_counters() {
    let dir = TestDir::new("system-health");
    let harness = TestHarness::new();
    mount(&harness, fast_config()).await;
    register_foreign_thing(&harness, SUBJECT_A);
    let _emitted = emit_fact_observed(&harness, SUBJECT_A, json!({ "on": true })).await;

    let health = wait_for_tracked_subjects(&harness, 1, AWAIT_TIMEOUT).await;
    assert!(health.tracked_subjects >= 1);
    assert_eq!(
        health.online + health.stale + health.offline,
        health.tracked_subjects
    );
    assert!(
        health.observed_events > 0,
        "bus telemetry must have counted the events the adapter observed"
    );

    let bus = harness.bus();
    assert!(
        bus.schemas().is_retained(&system_health_name()),
        "system.health@1 must be declared retained"
    );
    assert!(
        !bus.schemas().is_retained(&device_health_name()),
        "device.health@1 must not be declared retained: one Thing cannot retain one fact per subject"
    );

    let system_path = Path::new(SYSTEM_THING_PATH).expect("static system path is valid");
    let thing_id = bus
        .paths()
        .resolve(&system_path)
        .expect("the system Thing is mounted");
    let retained = bus
        .retained_event(thing_id, &system_health_name())
        .expect("a retained system.health@1 fact must be stored");
    assert_eq!(retained.path.as_str(), SYSTEM_THING_PATH);
    let retained_health = parse_system_health(&retained);
    assert!(retained_health.tracked_subjects >= 1);
    assert_eq!(
        retained_health.online + retained_health.stale + retained_health.offline,
        retained_health.tracked_subjects
    );
    assert!(retained_health.observed_events > 0);

    // No per-subject health fact is retained, so a late subscriber cannot be handed a stale
    // single-subject snapshot by the bus.
    let health_path = Path::new(HEALTH_THING_PATH).expect("static health path is valid");
    if let Some(health_thing_id) = bus.paths().resolve(&health_path) {
        assert!(
            bus.retained_event(health_thing_id, &device_health_name())
                .is_none(),
            "device.health@1 must not be retained"
        );
    }

    // A late subscriber is handed the retained fact without waiting for the next tick.
    let late = bus.subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(system_path),
            SchemaPattern::Exact(system_health_name()),
        )
        .with_retained(true),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let delivery = tokio::time::timeout(AWAIT_TIMEOUT, late.recv())
        .await
        .expect("the retained system.health@1 replay arrives")
        .expect("the late subscription stays open");
    assert_eq!(delivery.event.path.as_str(), SYSTEM_THING_PATH);
    assert_eq!(delivery.event.schema, system_health_name());
    assert!(matches!(delivery.event.kind, EventKind::Fact));

    dir.assert_untouched();
    harness.shutdown();
}

#[tokio::test]
async fn export_bundle_never_carries_a_planted_secret() {
    let dir = TestDir::new("redaction");
    let harness = TestHarness::new();
    mount(&harness, stable_config()).await;
    register_foreign_thing(&harness, SUBJECT_A);

    let _emitted = emit_fact_observed(&harness, SUBJECT_A, planted_payload()).await;
    wait_for_tracked_subjects(&harness, 1, AWAIT_TIMEOUT).await;

    let (response, parsed) = export_ok(&harness, json!({})).await;
    let wire_json = serde_json::to_string(&response.payload).expect("payload serializes");
    let bundle_json = parsed.bundle.to_json().expect("bundle serializes");

    let row = parsed
        .bundle
        .subjects
        .iter()
        .find(|subject| subject.subject_path == SUBJECT_A)
        .expect("the bundle tracks /test/thing-a");
    assert_eq!(row.state, HealthState::Online);
    assert_eq!(row.last_schema.as_deref(), Some(schemas::switch().as_str()));
    assert!(row.observed_events >= 1);

    for fragment in PLANTED_FRAGMENTS {
        assert!(
            !bundle_json.contains(fragment),
            "the bundle leaked the planted secret {fragment:?}: {bundle_json}"
        );
        assert!(
            !wire_json.contains(fragment),
            "the response payload leaked the planted secret {fragment:?}: {wire_json}"
        );
    }
    assert!(
        !contains_secret_like(&bundle_json),
        "the bundle must pass the redactor's own self-check: {bundle_json}"
    );
    assert!(
        !contains_secret_like(&wire_json),
        "the response payload must pass the redactor's own self-check: {wire_json}"
    );
    assert_no_secret_shaped_values(&bundle_json, "the bundle");
    assert_no_secret_shaped_values(&wire_json, "the response payload");

    // The document put on the wire is the one the fail-closed gate checked.
    let gated_text = parsed
        .bundle
        .to_json()
        .expect("the answered bundle serializes");
    let gated_value: Value = serde_json::from_str(&gated_text).expect("the gated text is JSON");
    assert_eq!(
        response.payload["bundle"], gated_value,
        "the wire payload must be the gated document"
    );

    dir.assert_untouched();
    harness.shutdown();
}

/// Secret-shaped text in a field the exporter *does* read must not survive on the wire, and the
/// wire payload must be the document the fail-closed gate actually checked.
///
/// The exporter never copies event payloads, so the planted-payload test above cannot prove the
/// redaction property on its own. Here the secrets live in Thing paths, which are copied into
/// every subject row.
#[tokio::test]
async fn the_wire_payload_is_the_gated_redacted_document() {
    let dir = TestDir::new("wire-gate");
    let harness = TestHarness::new();
    mount(&harness, stable_config()).await;

    let ids_path = secret_path_access_key_ids();
    for path in [SECRET_PATH_IPV4, SECRET_PATH_API_KEY, ids_path.as_str()] {
        register_foreign_thing(&harness, path);
        let _emitted = emit_fact_observed(&harness, path, json!({ "on": true })).await;
    }
    wait_for_tracked_subjects(&harness, 3, AWAIT_TIMEOUT).await;

    let (response, parsed) = export_ok(&harness, json!({})).await;
    let wire_json = serde_json::to_string(&response.payload).expect("payload serializes");

    // Every planted fragment is gone from the exact bytes that go on the bus.
    for fragment in PATH_PLANTED_FRAGMENTS {
        assert!(
            !wire_json.contains(fragment),
            "the wire payload leaked the path-planted secret {fragment:?}: {wire_json}"
        );
    }
    assert!(
        wire_json.contains("[redacted]"),
        "the wire payload must show that something was redacted: {wire_json}"
    );
    assert!(
        !contains_secret_like(&wire_json),
        "the wire payload must pass the redactor's own self-check: {wire_json}"
    );
    assert_no_secret_shaped_values(&wire_json, "the response payload");

    // The answered document is the gated one, not the struct that produced it.
    let gated_text = parsed
        .bundle
        .to_json()
        .expect("the answered bundle serializes");
    let gated_value: Value = serde_json::from_str(&gated_text).expect("the gated text is JSON");
    assert_eq!(
        response.payload["bundle"], gated_value,
        "the wire payload must be the gated document"
    );

    // And every row the exporter answered with is the scrubbed path, never the raw one.
    assert_eq!(parsed.bundle.subjects.len(), 3);
    for row in &parsed.bundle.subjects {
        for fragment in PATH_PLANTED_FRAGMENTS {
            assert!(
                !row.subject_path.contains(fragment),
                "a subject row kept the planted fragment {fragment:?}: {}",
                row.subject_path
            );
        }
    }

    dir.assert_untouched();
    harness.shutdown();
}

/// Facts of an `ephemeral` schema are live-only (RULES.md rule 4): this adapter must never track
/// them, never count them and never export a row for them.
#[tokio::test]
async fn ephemeral_schema_facts_are_never_tracked_or_counted() {
    let dir = TestDir::new("ephemeral");
    let harness = TestHarness::new();

    // Registered before the adapter starts, so the adapter's own initial schema list already
    // contains it and no refresh timing is involved.
    let ephemeral = SchemaName::parse("test.ephemeral@1").expect("static schema name is valid");
    harness
        .register_schema(
            Schema::new(ephemeral.clone(), json!({ "type": "object" })).with_ephemeral(true),
        )
        .expect("the ephemeral schema registers");

    mount(&harness, stable_config()).await;
    register_foreign_thing(&harness, SUBJECT_A);
    harness
        .register_thing(SUBJECT_B, vec![ephemeral.clone()], Vec::new())
        .expect("the ephemeral Thing mounts");

    let _emitted = emit_fact_observed(&harness, SUBJECT_A, json!({ "on": true })).await;
    harness
        .emit(SUBJECT_B, ephemeral.clone(), json!({ "value": 1 }))
        .expect("the ephemeral fact is accepted");

    let system = wait_for_tracked_subjects(&harness, 1, AWAIT_TIMEOUT).await;
    assert_eq!(system.tracked_subjects, 1);

    // The tracker never grows a second subject, however long the bus keeps talking.
    for event in collect_facts(
        &harness,
        SYSTEM_THING_PATH,
        system_health_name(),
        SETTLE_WINDOW,
    )
    .await
    {
        let health = parse_system_health(&event);
        assert_eq!(
            health.tracked_subjects, 1,
            "an ephemeral fact must never be tracked: {}",
            event.payload
        );
    }

    // No per-subject health fact ever names the ephemeral Thing.
    for event in collect_facts(
        &harness,
        HEALTH_THING_PATH,
        device_health_name(),
        SETTLE_WINDOW,
    )
    .await
    {
        let health = parse_device_health(&event);
        assert_ne!(
            health.subject_path, SUBJECT_B,
            "an ephemeral Thing must never become a health subject"
        );
    }

    // And the export agrees.
    let (_, parsed) = export_ok(&harness, json!({})).await;
    let paths: Vec<&str> = parsed
        .bundle
        .subjects
        .iter()
        .map(|row| row.subject_path.as_str())
        .collect();
    assert_eq!(paths, vec![SUBJECT_A]);

    dir.assert_untouched();
    harness.shutdown();
}

#[tokio::test]
async fn export_options_shape_the_subject_rows() {
    let dir = TestDir::new("export-options");
    let harness = TestHarness::new();
    mount(&harness, stable_config()).await;
    for path in [SUBJECT_A, SUBJECT_B, SUBJECT_C] {
        register_foreign_thing(&harness, path);
        let _emitted = emit_fact_observed(&harness, path, json!({ "on": true })).await;
    }
    wait_for_tracked_subjects(&harness, 3, AWAIT_TIMEOUT).await;

    // Default request: every tracked subject, sorted by path.
    let (full_event, full) = export_ok(&harness, json!({})).await;
    let full_paths: Vec<&str> = full
        .bundle
        .subjects
        .iter()
        .map(|row| row.subject_path.as_str())
        .collect();
    assert_eq!(full_paths, vec![SUBJECT_A, SUBJECT_B, SUBJECT_C]);
    assert_eq!(
        full_event.payload["bundle"]["subjects"]
            .as_array()
            .map(Vec::len),
        Some(3)
    );

    // `include_subjects: false` omits every subject row.
    let (omitted_event, omitted) = export_ok(&harness, json!({ "include_subjects": false })).await;
    assert!(omitted.bundle.subjects.is_empty());
    assert_eq!(
        omitted_event.payload["bundle"]["subjects"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );

    // `max_subjects` truncates the sorted rows.
    let (_, truncated) =
        export_ok(&harness, json!({ "include_subjects": true, "max_subjects": 2 })).await;
    let truncated_paths: Vec<&str> = truncated
        .bundle
        .subjects
        .iter()
        .map(|row| row.subject_path.as_str())
        .collect();
    assert_eq!(truncated_paths, vec![SUBJECT_A, SUBJECT_B]);

    // `max_subjects: 0` yields an empty subject array.
    let (none_event, none) = export_ok(&harness, json!({ "max_subjects": 0 })).await;
    assert!(none.bundle.subjects.is_empty());
    assert_eq!(
        none_event.payload["bundle"]["subjects"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );

    dir.assert_untouched();
    harness.shutdown();
}

#[tokio::test]
async fn two_back_to_back_exports_are_identical_apart_from_volatile_fields() {
    let dir = TestDir::new("determinism");
    let harness = TestHarness::new();
    mount(&harness, stable_config()).await;
    for path in [SUBJECT_A, SUBJECT_B] {
        register_foreign_thing(&harness, path);
        let _emitted = emit_fact_observed(&harness, path, json!({ "on": true })).await;
    }
    wait_for_tracked_subjects(&harness, 2, AWAIT_TIMEOUT).await;

    let (_, first) = export_ok(&harness, json!({})).await;
    let (_, second) = export_ok(&harness, json!({})).await;

    // The serializer itself is byte-for-byte deterministic for one bundle.
    let first_json = first.bundle.to_json().expect("first bundle serializes");
    assert_eq!(
        first_json,
        first.bundle.to_json().expect("first bundle serializes again")
    );
    let second_json = second.bundle.to_json().expect("second bundle serializes");

    let mut first_value: Value = serde_json::from_str(&first_json).expect("bundle is JSON");
    let mut second_value: Value = serde_json::from_str(&second_json).expect("bundle is JSON");
    assert!(first_value.get("generated_at").is_some());
    assert!(second_value.get("generated_at").is_some());
    strip_volatile_fields(&mut first_value);
    strip_volatile_fields(&mut second_value);
    assert_eq!(
        first_value, second_value,
        "two back-to-back exports must agree on everything but the time- and \
         traffic-derived fields"
    );

    // Counters only ever move forwards.
    assert!(second.bundle.bus.observed_events >= first.bundle.bus.observed_events);
    assert!(second.bundle.system.observed_events >= first.bundle.system.observed_events);

    dir.assert_untouched();
    harness.shutdown();
}

#[tokio::test]
async fn oversized_bundle_fails_closed_with_bundle_too_large() {
    let dir = TestDir::new("size-cap");
    let harness = TestHarness::new();
    mount(&harness, stable_config().with_max_bundle_bytes(1_024)).await;
    for path in [
        SUBJECT_A, SUBJECT_B, SUBJECT_C, SUBJECT_D, SUBJECT_E, SUBJECT_F,
    ] {
        register_foreign_thing(&harness, path);
        let _emitted = emit_fact_observed(&harness, path, json!({ "on": true })).await;
    }
    wait_for_tracked_subjects(&harness, 6, AWAIT_TIMEOUT).await;

    let response = export(&harness, json!({})).await;
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "expected a correlated response, got {:?}",
        response.kind
    );
    assert_eq!(
        response.schema,
        schemas::adapter_error(),
        "an oversized bundle must be refused with adapter.error@1"
    );
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("bundle_too_large"));
    assert!(
        response.payload.get("bundle").is_none(),
        "no partial or truncated bundle may be emitted: {}",
        response.payload
    );

    dir.assert_untouched();
    harness.shutdown();
}
