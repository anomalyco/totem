//! End-to-end bus tests for the TIMER helper (`helper.timer@1` + `timer.finished@1`).
//!
//! Every assertion goes through a real hardened `totem-core` `EventBus` + `Supervisor` booted by
//! `totem_adapter_sdk::TestHarness`: Requests are correlated, state Facts are retained, and a
//! downstream `totem-core` `Flow` subscribes to `timer.finished@1` so the tests also prove that
//! a finished timer makes a downstream subscriber trigger.
//!
//! Time is driven deterministically with `common::emit_tick_at`, which stamps a `clock.tick@1`
//! Fact with an explicit `emitted_at`; the only real waits are short bounded windows used to
//! assert that something did NOT happen.

mod common;

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use totem_adapter_helpers::schemas::{
    helper_timer, helper_timer_request, timer_finished, TimerAction, TimerRequest,
};
use totem_adapter_helpers::timer::TimerConfig;
use totem_adapter_helpers::HelpersConfig;
use totem_adapter_sdk::schemas::{adapter_error, switch};
use totem_adapter_sdk::{SdkResult, TestHarness};
use totem_core::{Adapter, Event, EventKind};

/// Thing path of the timer under test.
const TIMER_PATH: &str = "/helpers/laundry";
/// Thing path of the downstream subscriber's sink.
const SINK_PATH: &str = "/flows/sink";
/// Thing path a second, untouched timer lives at (used for "fresh timer" assertions).
const FRESH_TIMER_PATH: &str = "/helpers/brew";
/// Path the synthetic clock schedule emits its ticks on.
const CLOCK_PATH: &str = "/clock/tick";

/// Short bounded settle time: long enough for an already-emitted tick to be processed by the
/// adapter's observer subscription, short enough to keep the suite fast.
const SETTLE: Duration = Duration::from_millis(250);
/// Short bounded quiet window for "nothing must arrive" assertions.
const QUIET: Duration = Duration::from_millis(400);

// ---------------------------------------------------------------------------
// Local scaffolding (private to this file)
// ---------------------------------------------------------------------------

/// Builds the Helpers config with the 60s timer under test.
fn laundry_config() -> HelpersConfig {
    HelpersConfig::new("/helpers").with_timer(TimerConfig::new(TIMER_PATH, "Laundry Timer", 60.0))
}

/// Builds a Helpers config with the 60s timer under test plus a second, untouched 30s timer.
fn two_timer_config() -> HelpersConfig {
    laundry_config().with_timer(TimerConfig::new(FRESH_TIMER_PATH, "Brew Timer", 30.0))
}

/// Boots a harness with the Helpers adapter mounted and ready.
async fn harness_with_timer(config: HelpersConfig) -> SdkResult<TestHarness> {
    let harness = TestHarness::new();
    let app = common::helpers_app(config)?;
    common::mount_helpers(&harness, app).await?;
    Ok(harness)
}

/// Boots a harness with the timer plus the downstream `timer.finished@1` subscriber Flow.
async fn harness_with_sink() -> SdkResult<TestHarness> {
    let harness = harness_with_timer(laundry_config()).await?;
    let sink = harness.register_thing(SINK_PATH, vec![switch()], Vec::new())?;
    let flow = common::timer_finished_flow("laundry-sink-flow", TIMER_PATH, SINK_PATH, sink)?;
    harness
        .mount_adapter(Arc::clone(&flow) as Arc<dyn Adapter>)
        .await?;
    Ok(harness)
}

/// Sends one typed `helper.timer.request@1` Request to `path` as root.
async fn send(
    harness: &TestHarness,
    path: &str,
    action: TimerAction,
    duration_secs: Option<f64>,
) -> SdkResult<Event> {
    let request = TimerRequest {
        action,
        duration_secs,
    };
    harness
        .request(path, helper_timer_request(), serde_json::to_value(request)?)
        .await
}

/// Asserts `event` is a correlated Response carrying the helper's own `helper.timer@1` state.
fn state_response(event: &Event) -> Value {
    assert!(
        matches!(event.kind, EventKind::Response { .. }),
        "expected a correlated Response, got {:?}",
        event.kind
    );
    assert_eq!(
        event.schema,
        helper_timer(),
        "expected a helper.timer@1 Response payload, got {} ({})",
        event.schema,
        event.payload
    );
    event.payload.clone()
}

/// Asserts `event` is a correlated `adapter.error@1` Response with `code`.
fn assert_adapter_error(event: &Event, code: &str) {
    assert!(
        matches!(event.kind, EventKind::Response { .. }),
        "expected a correlated Response, got {:?}",
        event.kind
    );
    assert_eq!(
        event.schema,
        adapter_error(),
        "expected an adapter.error@1 Response, got {} ({})",
        event.schema,
        event.payload
    );
    assert_eq!(
        event.payload["ok"],
        json!(false),
        "payload: {}",
        event.payload
    );
    assert_eq!(
        event.payload["code"],
        json!(code),
        "payload: {}",
        event.payload
    );
}

/// Reads a finite number out of a state payload, failing loudly when it is missing.
fn number(payload: &Value, key: &str) -> f64 {
    payload[key]
        .as_f64()
        .unwrap_or_else(|| panic!("'{key}' is not a number in {payload}"))
}

/// Reads the `state` phase out of a state payload.
fn phase(payload: &Value) -> String {
    payload["state"]
        .as_str()
        .unwrap_or_else(|| panic!("'state' is not a string in {payload}"))
        .to_owned()
}

/// Asserts two seconds values agree within a millisecond.
fn assert_close(actual: f64, expected: f64, what: &str) {
    assert!(
        (actual - expected).abs() < 1e-3,
        "{what}: expected {expected}, got {actual}"
    );
}

/// Returns the retained `helper.timer@1` payload for `path`, failing loudly when absent.
fn retained_state(harness: &TestHarness, path: &str) -> Value {
    common::retained_payload(harness, path, &helper_timer())
        .unwrap_or_else(|| panic!("no retained helper.timer@1 for {path}"))
}

/// Parses the `finished_at` field of a `timer.finished@1` payload.
fn finished_at(payload: &Value) -> DateTime<Utc> {
    let raw = payload["finished_at"]
        .as_str()
        .unwrap_or_else(|| panic!("'finished_at' is not a string in {payload}"));
    DateTime::parse_from_rfc3339(raw)
        .unwrap_or_else(|err| panic!("'finished_at' value '{raw}' is not RFC 3339: {err}"))
        .with_timezone(&Utc)
}

/// Asserts the downstream Flow's sink Fact arrived and was caused by a timer completion.
fn assert_sink_triggered(payload: &Value) {
    assert_eq!(
        payload["on"],
        json!(true),
        "downstream sink Fact must switch on: {payload}"
    );
    assert!(
        payload.get("triggered_by").is_some(),
        "downstream sink Fact must carry 'triggered_by' proving it was caused by the \
         timer.finished@1 event: {payload}"
    );
}

/// Gives an already-emitted event a bounded moment to reach its subscriber.
async fn settle() {
    tokio::time::sleep(SETTLE).await;
}

// ---------------------------------------------------------------------------
// 1. Initial state
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timer_starts_idle_with_a_retained_state() {
    let harness = harness_with_timer(laundry_config()).await.expect("harness");

    // The initial state Fact is emitted before readiness, so it is already observable.
    let payload = common::expect_fact(&harness, TIMER_PATH, helper_timer()).await;
    assert_eq!(phase(&payload), "idle", "payload: {payload}");
    assert_close(number(&payload, "duration_secs"), 60.0, "duration_secs");
    assert_close(number(&payload, "remaining_secs"), 60.0, "remaining_secs");
    assert_close(number(&payload, "elapsed_secs"), 0.0, "elapsed_secs");

    // It is also retained, so a Flow attaching later still sees the current value.
    let retained = retained_state(&harness, TIMER_PATH);
    assert_eq!(
        retained, payload,
        "retained state must equal the seeded Fact"
    );
}

// ---------------------------------------------------------------------------
// 2. Lifecycle
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timer_start_pause_resume_lifecycle() {
    let harness = harness_with_timer(laundry_config()).await.expect("harness");

    let started = state_response(
        &send(&harness, TIMER_PATH, TimerAction::Start, None)
            .await
            .expect("start request"),
    );
    assert_eq!(phase(&started), "active", "start response: {started}");
    assert_eq!(
        phase(&retained_state(&harness, TIMER_PATH)),
        "active",
        "retained state after start"
    );

    let paused = state_response(
        &send(&harness, TIMER_PATH, TimerAction::Pause, None)
            .await
            .expect("pause request"),
    );
    assert_eq!(phase(&paused), "paused", "pause response: {paused}");
    let duration = number(&paused, "duration_secs");
    let remaining = number(&paused, "remaining_secs");
    assert!(
        remaining >= 0.0,
        "remaining_secs must not be negative: {paused}"
    );
    assert!(
        remaining <= duration,
        "remaining_secs {remaining} must not exceed duration_secs {duration}"
    );
    assert_eq!(
        phase(&retained_state(&harness, TIMER_PATH)),
        "paused",
        "retained state after pause"
    );

    let resumed = state_response(
        &send(&harness, TIMER_PATH, TimerAction::Resume, None)
            .await
            .expect("resume request"),
    );
    assert_eq!(phase(&resumed), "active", "resume response: {resumed}");
    assert_eq!(
        phase(&retained_state(&harness, TIMER_PATH)),
        "active",
        "retained state after resume"
    );
}

// ---------------------------------------------------------------------------
// 3 + 4. Finishing drives a downstream subscriber
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timer_finish_emits_timer_finished_and_triggers_a_downstream_subscriber() {
    let harness = harness_with_sink().await.expect("harness with sink");

    state_response(
        &send(&harness, TIMER_PATH, TimerAction::Start, None)
            .await
            .expect("start request"),
    );
    let before_finish = Utc::now();
    state_response(
        &send(&harness, TIMER_PATH, TimerAction::Finish, None)
            .await
            .expect("finish request"),
    );

    let finished = common::expect_fact(&harness, TIMER_PATH, timer_finished()).await;
    assert_close(number(&finished, "duration_secs"), 60.0, "duration_secs");
    assert!(
        number(&finished, "elapsed_secs") >= 0.0,
        "elapsed_secs must not be negative: {finished}"
    );
    let at = finished_at(&finished);
    assert!(
        at >= before_finish - ChronoDuration::seconds(5),
        "finished_at {at} must not predate the finish request"
    );

    // The downstream subscriber triggered off the timer.finished@1 event.
    let sink_payload = common::expect_fact(&harness, SINK_PATH, switch()).await;
    assert_sink_triggered(&sink_payload);

    // A finished timer is idle again and holds no elapsed time.
    let retained = retained_state(&harness, TIMER_PATH);
    assert_eq!(
        phase(&retained),
        "idle",
        "retained after finish: {retained}"
    );
    assert_close(number(&retained, "elapsed_secs"), 0.0, "elapsed_secs");
}

#[tokio::test]
async fn timer_finish_from_paused_also_emits_finished() {
    let harness = harness_with_sink().await.expect("harness with sink");

    state_response(
        &send(&harness, TIMER_PATH, TimerAction::Start, None)
            .await
            .expect("start request"),
    );
    let paused = state_response(
        &send(&harness, TIMER_PATH, TimerAction::Pause, None)
            .await
            .expect("pause request"),
    );
    assert_eq!(phase(&paused), "paused", "pause response: {paused}");

    let finished_response = state_response(
        &send(&harness, TIMER_PATH, TimerAction::Finish, None)
            .await
            .expect("finish request"),
    );
    assert_eq!(
        phase(&finished_response),
        "idle",
        "finish from paused returns to idle: {finished_response}"
    );

    let finished = common::expect_fact(&harness, TIMER_PATH, timer_finished()).await;
    assert!(
        number(&finished, "elapsed_secs") >= 0.0,
        "elapsed_secs must not be negative: {finished}"
    );
    assert!(
        number(&finished, "elapsed_secs") <= number(&finished, "duration_secs"),
        "elapsed must never exceed the duration: {finished}"
    );

    let sink_payload = common::expect_fact(&harness, SINK_PATH, switch()).await;
    assert_sink_triggered(&sink_payload);
}

// ---------------------------------------------------------------------------
// 5. Cancel
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timer_cancel_returns_to_idle_without_finishing() {
    let harness = harness_with_sink().await.expect("harness with sink");

    state_response(
        &send(&harness, TIMER_PATH, TimerAction::Start, None)
            .await
            .expect("start request"),
    );
    let cancelled = state_response(
        &send(&harness, TIMER_PATH, TimerAction::Cancel, None)
            .await
            .expect("cancel request"),
    );
    assert_eq!(phase(&cancelled), "idle", "cancel response: {cancelled}");
    assert_close(number(&cancelled, "elapsed_secs"), 0.0, "elapsed_secs");

    let retained = retained_state(&harness, TIMER_PATH);
    assert_eq!(
        phase(&retained),
        "idle",
        "retained after cancel: {retained}"
    );
    assert_close(number(&retained, "elapsed_secs"), 0.0, "elapsed_secs");

    // A cancelled run never reports completion: neither the finished Fact nor a downstream
    // trigger may appear.
    harness.drain_events();
    common::assert_no_fact(&harness, TIMER_PATH, timer_finished(), QUIET).await;
    common::assert_no_fact(&harness, SINK_PATH, switch(), QUIET).await;
}

// ---------------------------------------------------------------------------
// 6. Invalid transitions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timer_rejects_invalid_transitions() {
    let harness = harness_with_timer(laundry_config()).await.expect("harness");
    let idle = retained_state(&harness, TIMER_PATH);
    assert_eq!(phase(&idle), "idle", "precondition: {idle}");

    for action in [
        TimerAction::Pause,
        TimerAction::Resume,
        TimerAction::Cancel,
        TimerAction::Finish,
    ] {
        let response = send(&harness, TIMER_PATH, action, None)
            .await
            .unwrap_or_else(|err| panic!("{action:?} request failed to round-trip: {err}"));
        assert_adapter_error(&response, "invalid_transition");

        // A rejected Request leaves state exactly as it was.
        let retained = retained_state(&harness, TIMER_PATH);
        assert_eq!(retained, idle, "{action:?} must not change retained state");
    }

    // Rejecting `finish` on an idle timer must not fabricate a completion either.
    harness.drain_events();
    common::assert_no_fact(&harness, TIMER_PATH, timer_finished(), QUIET).await;
}

// ---------------------------------------------------------------------------
// 7 + 8. Clock ticks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timer_advances_on_clock_ticks_and_finishes_when_time_runs_out() {
    let harness = harness_with_sink().await.expect("harness with sink");

    state_response(
        &send(&harness, TIMER_PATH, TimerAction::Start, None)
            .await
            .expect("start request"),
    );

    // Half-way through the 60s run: still active, no completion.
    let half_way = Utc::now() + ChronoDuration::seconds(30);
    common::emit_tick_at(&harness, CLOCK_PATH, half_way, 1).expect("tick at +30s");
    settle().await;
    common::assert_no_fact(&harness, TIMER_PATH, timer_finished(), QUIET).await;
    assert_eq!(
        phase(&retained_state(&harness, TIMER_PATH)),
        "active",
        "a tick inside the duration must leave the timer running"
    );

    // Well past the deadline: the timer finishes and the downstream subscriber triggers.
    let past_deadline = Utc::now() + ChronoDuration::seconds(120);
    common::emit_tick_at(&harness, CLOCK_PATH, past_deadline, 2).expect("tick at +120s");

    let finished = common::expect_fact(&harness, TIMER_PATH, timer_finished()).await;
    assert_close(number(&finished, "duration_secs"), 60.0, "duration_secs");
    assert!(
        number(&finished, "elapsed_secs") >= 0.0,
        "elapsed_secs must not be negative: {finished}"
    );
    assert_close(
        number(&finished, "elapsed_secs"),
        60.0,
        "elapsed_secs is clamped to the duration",
    );
    let at = finished_at(&finished);
    assert!(
        (at - past_deadline).num_milliseconds().abs() <= 1_000,
        "finished_at {at} must follow the tick's own emitted_at {past_deadline}"
    );

    let sink_payload = common::expect_fact(&harness, SINK_PATH, switch()).await;
    assert_sink_triggered(&sink_payload);

    assert_eq!(
        phase(&retained_state(&harness, TIMER_PATH)),
        "idle",
        "a timer that ran out is idle again"
    );
}

#[tokio::test]
async fn timer_does_not_rewind_on_a_backwards_tick() {
    let harness = harness_with_sink().await.expect("harness with sink");

    state_response(
        &send(&harness, TIMER_PATH, TimerAction::Start, None)
            .await
            .expect("start request"),
    );

    // Finish the run with a tick far past the deadline.
    common::emit_tick_at(
        &harness,
        CLOCK_PATH,
        Utc::now() + ChronoDuration::seconds(120),
        1,
    )
    .expect("tick at +120s");
    let finished = common::expect_fact(&harness, TIMER_PATH, timer_finished()).await;
    assert_close(number(&finished, "duration_secs"), 60.0, "duration_secs");
    assert_sink_triggered(&common::expect_fact(&harness, SINK_PATH, switch()).await);

    let after_finish = retained_state(&harness, TIMER_PATH);
    assert_eq!(phase(&after_finish), "idle", "retained: {after_finish}");

    // A clock that steps backwards must neither rewind nor complete anything a second time.
    common::emit_tick_at(
        &harness,
        CLOCK_PATH,
        Utc::now() - ChronoDuration::seconds(3_600),
        2,
    )
    .expect("backwards tick");
    settle().await;

    common::assert_no_fact(&harness, TIMER_PATH, timer_finished(), QUIET).await;
    common::assert_no_fact(&harness, SINK_PATH, switch(), QUIET).await;

    let retained = retained_state(&harness, TIMER_PATH);
    assert_eq!(
        retained, after_finish,
        "a backwards tick must not corrupt the retained state"
    );
    assert_eq!(phase(&retained), "idle", "retained: {retained}");
    assert_close(number(&retained, "elapsed_secs"), 0.0, "elapsed_secs");
}

// ---------------------------------------------------------------------------
// 9. Duration override
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timer_start_accepts_a_duration_override_and_validates_it() {
    let harness = harness_with_timer(two_timer_config())
        .await
        .expect("harness with two timers");

    // A valid override replaces the configured 60s duration for this run.
    let started = state_response(
        &send(&harness, TIMER_PATH, TimerAction::Start, Some(5.0))
            .await
            .expect("start with override"),
    );
    assert_eq!(phase(&started), "active", "start response: {started}");
    assert_close(number(&started, "duration_secs"), 5.0, "duration_secs");
    assert_close(
        number(&retained_state(&harness, TIMER_PATH), "duration_secs"),
        5.0,
        "retained duration_secs",
    );

    // An invalid override is rejected on a fresh, idle timer and changes nothing.
    let fresh_idle = retained_state(&harness, FRESH_TIMER_PATH);
    assert_eq!(phase(&fresh_idle), "idle", "precondition: {fresh_idle}");
    assert_close(number(&fresh_idle, "duration_secs"), 30.0, "duration_secs");

    for bad in [0.0, -1.0] {
        let response = send(&harness, FRESH_TIMER_PATH, TimerAction::Start, Some(bad))
            .await
            .unwrap_or_else(|err| panic!("start with duration {bad} failed to round-trip: {err}"));
        assert_adapter_error(&response, "out_of_range");

        let retained = retained_state(&harness, FRESH_TIMER_PATH);
        assert_eq!(
            retained, fresh_idle,
            "a rejected duration override of {bad} must leave the timer untouched"
        );
    }
}

// ---------------------------------------------------------------------------
// 10. Quiet on ordinary ticks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timer_emits_no_state_fact_on_every_tick() {
    let harness = harness_with_sink().await.expect("harness with sink");

    // The lifecycle change emits exactly one state Fact, which this consumes.
    state_response(
        &send(&harness, TIMER_PATH, TimerAction::Start, None)
            .await
            .expect("start request"),
    );
    harness.drain_events();

    // Five ticks, each well inside the 60s run: none changes the phase, so none may emit.
    for sequence in 1..=5 {
        common::emit_tick_at(
            &harness,
            CLOCK_PATH,
            Utc::now() + ChronoDuration::seconds(5 * sequence),
            sequence as u64,
        )
        .expect("tick inside the duration");
    }
    settle().await;

    // Asserted: ZERO further helper.timer@1 Facts (and zero timer.finished@1 Facts) after the
    // single start Fact, i.e. the timer never spams one state Fact per tick.
    common::assert_no_fact(&harness, TIMER_PATH, helper_timer(), QUIET).await;
    common::assert_no_fact(&harness, TIMER_PATH, timer_finished(), QUIET).await;

    // Liveness: the tick subscription really was consuming those ticks, because a tick past the
    // deadline still completes the run and drives the downstream subscriber.
    common::emit_tick_at(
        &harness,
        CLOCK_PATH,
        Utc::now() + ChronoDuration::seconds(120),
        6,
    )
    .expect("tick past the deadline");
    common::expect_fact(&harness, TIMER_PATH, timer_finished()).await;
    assert_sink_triggered(&common::expect_fact(&harness, SINK_PATH, switch()).await);
}

/// A timer ends when it is due, not on the next clock tick: a one second timer is not left
/// running for the rest of the minute. No tick is sent here at all.
#[tokio::test]
async fn a_timer_finishes_when_it_is_due_without_waiting_for_a_clock_tick() {
    const TEA: &str = "/helpers/tea";
    let harness = harness_with_timer(HelpersConfig::new("/helpers").with_timer(TimerConfig::new(TEA, "Tea timer", 0.2)))
        .await
        .expect("helpers boot");
    let started = harness
        .request(TEA, helper_timer_request(), json!({ "action": "start" }))
        .await
        .expect("the start request is answered");
    assert_eq!(started.payload["state"], json!("active"), "{}", started.payload);

    let finished = common::expect_fact(&harness, TEA, timer_finished()).await;
    assert_eq!(finished["duration_secs"], json!(0.2), "{finished}");
    common::expect_fact_where(&harness, TEA, helper_timer(), |state| state["state"] == json!("idle")).await;

    // Paused, it does not end; resumed, it ends when what was left has run.
    harness.request(TEA, helper_timer_request(), json!({ "action": "start", "duration_secs": 0.3 })).await.expect("started");
    let paused = harness.request(TEA, helper_timer_request(), json!({ "action": "pause" })).await.expect("paused");
    assert_eq!(paused.payload["state"], json!("paused"), "{}", paused.payload);
    common::assert_no_fact(&harness, TEA, timer_finished(), QUIET).await;
    harness.request(TEA, helper_timer_request(), json!({ "action": "resume" })).await.expect("resumed");
    common::expect_fact(&harness, TEA, timer_finished()).await;
}
