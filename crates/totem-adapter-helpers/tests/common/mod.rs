//! Shared scaffolding for the `totem-adapter-helpers` end-to-end tests.
//!
//! Everything here boots a real hardened `totem-core` `EventBus` + `Supervisor` through
//! `totem-adapter-sdk`'s `TestHarness`, so the tests exercise grants, causality, retained
//! replay and request routing exactly as production does.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use totem_adapter_helpers::{build_adapter, HelpersConfig};
use totem_adapter_sdk::schemas::{
    self, brightness, clock_tick, switch, BrightnessState, ClockTick, SwitchState,
};
use totem_adapter_sdk::{AdapterApp, HandlerResponse, RequestContext, SdkResult, TestHarness};
use totem_core::{
    AdapterManifest, BusAction, DeliveryClass, EgressRule, Event, EventId, Flow, Grant,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, RouteFilter,
    SandboxCapability, SchemaName, SchemaPattern, SubscriberClass, ThingId,
};

/// How long an end-to-end assertion waits for an event before failing.
pub const WAIT: Duration = Duration::from_secs(3);

/// Builds the Helpers adapter for `config`.
pub fn helpers_app(config: HelpersConfig) -> SdkResult<Arc<AdapterApp>> {
    build_adapter(config)
}

/// Mounts a Helpers adapter and waits until it is fully ready.
pub async fn mount_helpers(harness: &TestHarness, app: Arc<AdapterApp>) -> SdkResult<()> {
    // As the hub does: a group passes a change on as the one who made it.
    harness
        .bus()
        .grants()
        .allow_acting_for_callers(totem_adapter_sdk::totem_core::Adapter::manifest(&*app).principal.clone());
    harness.mount_app(app).await?;
    Ok(())
}

/// Awaits the next Fact matching `path` and `schema`, returning its payload.
///
/// # Panics
///
/// Panics with a descriptive message when nothing arrives within [`WAIT`]; this is a test
/// helper, so a failed expectation should be loud.
pub async fn expect_fact(harness: &TestHarness, path: &str, schema: SchemaName) -> Value {
    match harness.next_fact_matching(path, schema.clone(), WAIT).await {
        Ok(event) => event.payload,
        Err(err) => panic!("expected a {schema} Fact on {path} within {WAIT:?}: {err}"),
    }
}

/// Awaits the next Fact matching `path` and `schema` whose payload satisfies `predicate`.
///
/// Events that do not match are consumed and discarded, so this is safe to call when
/// several Facts are in flight. Returns the whole Event so a test can assert on causality.
pub async fn expect_event_where<F>(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    predicate: F,
) -> Event
where
    F: Fn(&Value) -> bool,
{
    tokio::time::timeout(WAIT, async {
        loop {
            let event = harness
                .next_fact_matching(path, schema.clone(), WAIT)
                .await
                .unwrap_or_else(|err| panic!("no {schema} Fact on {path} matched the predicate: {err}"));
            if predicate(&event.payload) {
                return event;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {schema} Fact on {path} matched the predicate within {WAIT:?}"))
}

/// Awaits the next Fact matching `path` and `schema` whose payload satisfies `predicate`,
/// returning its payload.
pub async fn expect_fact_where<F>(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    predicate: F,
) -> Value
where
    F: Fn(&Value) -> bool,
{
    expect_event_where(harness, path, schema, predicate)
        .await
        .payload
}

/// Asserts that no Fact matching `path` and `schema` arrives within `window`.
pub async fn assert_no_fact(
    harness: &TestHarness,
    path: &str,
    schema: SchemaName,
    window: Duration,
) {
    if let Ok(event) = harness
        .next_fact_matching(path, schema.clone(), window)
        .await
    {
        panic!("unexpected {schema} Fact on {path}: {}", event.payload);
    }
}

/// Returns the in-memory retained payload for `(path, schema)`, if any.
///
/// This reads `totem-core`'s retained last-value map directly, which is the precise way to
/// assert "the state did NOT change" after a rejected Request: no event is emitted, so
/// there is nothing to await.
pub fn retained_payload(harness: &TestHarness, path: &str, schema: &SchemaName) -> Option<Value> {
    let parsed = Path::new(path).ok()?;
    let thing_id = harness.bus().paths().resolve(&parsed)?;
    harness
        .bus()
        .retained_event(thing_id, schema)
        .map(|event| event.payload)
}

/// Emits a `clock.tick@1` Fact whose `emitted_at` is `at`, registering `path` if needed.
///
/// Timers and utility-meter cycles read the tick's own `emitted_at`, so a test can drive
/// time forward deterministically without sleeping.
pub fn emit_tick_at(
    harness: &TestHarness,
    path: &str,
    at: DateTime<Utc>,
    sequence: u64,
) -> SdkResult<EventId> {
    let parsed = Path::new(path)?;
    if harness.bus().paths().resolve(&parsed).is_none() {
        harness.register_thing(path, vec![clock_tick()], Vec::new())?;
    }
    let tick = ClockTick {
        schedule: "test".to_owned(),
        interval_ms: 0,
        sequence,
        emitted_at: at,
    };
    harness.emit(path, clock_tick(), serde_json::to_value(&tick)?)
}

/// One request a stub device answered.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedRequest {
    /// Path the request targeted.
    pub path: String,
    /// Schema the request used.
    pub schema: String,
    /// Raw request payload.
    pub payload: Value,
    /// Causality trace id the request carried (proves fan-out preserves the caller's trace).
    pub trace_id: String,
    /// Immediate causal parent event id, if any.
    pub caused_by: Option<String>,
    /// Remaining hop budget the request carried.
    pub hop_count: u8,
}

#[derive(Debug, Default)]
struct StubCounters {
    in_flight: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
}

impl StubCounters {
    fn enter(&self) -> usize {
        use std::sync::atomic::Ordering;
        let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(current, Ordering::SeqCst);
        current
    }

    fn leave(&self) {
        self.in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Only the test owns the log. The handlers enqueue their observations before replying.
pub struct StubDeviceState {
    received: std::sync::mpsc::Receiver<RecordedRequest>,
    requests: Vec<RecordedRequest>,
    counters: Arc<StubCounters>,
}

impl StubDeviceState {
    pub fn recorded(&mut self) -> &[RecordedRequest] {
        self.requests.extend(self.received.try_iter());
        &self.requests
    }

    /// Returns how many requests targeted `path`.
    pub fn count_for(&mut self, path: &str) -> usize {
        self.recorded().iter().filter(|r| r.path == path).count()
    }

    /// Returns the payloads of every request targeting `path` with `schema`.
    pub fn payloads_for(&mut self, path: &str, schema: &str) -> Vec<Value> {
        self.recorded()
            .iter()
            .filter(|r| r.path == path && r.schema == schema)
            .map(|r| r.payload.clone())
            .collect()
    }

    /// Returns the highest number of requests this stub was handling at the same moment.
    pub fn peak_concurrency(&self) -> usize {
        self.counters.peak.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A stub member device adapter.
///
/// It owns every Thing in `things`, answers `switch@1` and `brightness@1` Requests by
/// echoing them back as Facts on the same Thing, and records what it received so a test can
/// assert on fan-out. It is the "member owner" a virtual group fans out to.
pub fn stub_device(
    name: &str,
    prefix: &str,
    things: &[&str],
) -> SdkResult<(Arc<AdapterApp>, StubDeviceState, PrincipalId)> {
    stub_device_with_delay(name, prefix, things, Duration::ZERO)
}

/// Like [`stub_device`], but every handler sleeps `delay` before answering so a test can
/// measure real concurrency.
pub fn stub_device_with_delay(
    name: &str,
    prefix: &str,
    things: &[&str],
    delay: Duration,
) -> SdkResult<(Arc<AdapterApp>, StubDeviceState, PrincipalId)> {
    let (record, received) = std::sync::mpsc::sync_channel(totem_adapter_helpers::config::MAX_GROUP_MEMBERS);
    let counters = Arc::new(StubCounters::default());
    let principal = PrincipalId::new(format!("/adapters/{name}"))?;

    let mut builder = AdapterApp::builder(name, prefix)?.egress_none();
    for thing in things {
        builder = builder.mount_thing(
            thing,
            vec![switch(), brightness()],
            vec![switch(), brightness()],
        )?;
    }

    for schema in [switch(), brightness()] {
        let record = record.clone();
        let counters = counters.clone();
        builder = builder.on_request_json(
            format!("{prefix}/**"),
            SchemaPattern::Exact(schema),
            move |req: RequestContext<()>| {
                let counters = counters.clone();
                let record = record.clone();
                async move {
                    counters.enter();
                    record
                        .try_send(RecordedRequest {
                            path: req.path().as_str().to_owned(),
                            schema: req.schema().as_str().to_owned(),
                            payload: req.payload().clone(),
                            trace_id: req.event.causality.trace_id.to_string(),
                            caused_by: req.event.causality.caused_by.map(|id| id.to_string()),
                            hop_count: req.event.causality.hop_count,
                        })
                        .expect("stub recording capacity");
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let response = if req.schema() == &switch() {
                        let on = req.payload().get("on").and_then(Value::as_bool).ok_or_else(|| {
                            totem_adapter_sdk::SdkError::handler(
                                "invalid_payload",
                                "switch@1 requires a boolean 'on'",
                            )
                        })?;
                        let fact = SwitchState { on };
                        req.emit_typed_fact_caused_by(&fact)?;
                        HandlerResponse::typed(&fact)
                    } else {
                        let level = req
                            .payload()
                            .get("level")
                            .and_then(Value::as_f64)
                            .filter(|level| level.is_finite())
                            .ok_or_else(|| {
                                totem_adapter_sdk::SdkError::handler(
                                    "invalid_payload",
                                    "brightness@1 requires a finite 'level'",
                                )
                            })?;
                        let fact = BrightnessState { level: level.clamp(0.0, 1.0) };
                        req.emit_typed_fact_caused_by(&fact)?;
                        HandlerResponse::typed(&fact)
                    };
                    counters.leave();
                    response
                }
            },
        )?;
    }
    let state = StubDeviceState { received, requests: Vec::new(), counters };
    Ok((Arc::new(builder.build()?), state, principal))
}

/// Builds a `totem-core` [`Flow`] that turns every `timer.finished@1` Fact on `source_path`
/// into a `switch@1` Fact on `sink_path`.
///
/// This is the downstream subscriber proving that a finished timer makes Flows trigger.
pub fn timer_finished_flow(
    name: &str,
    source_path: &str,
    sink_path: &str,
    sink_thing: ThingId,
) -> SdkResult<Arc<Flow>> {
    let principal = PrincipalId::new(format!("/adapters/{name}"))?;
    let source_glob = PathGlob::new(source_path)?;
    let sink = Path::new(sink_path)?;

    let manifest = AdapterManifest {
        name: name.to_owned(),
        version: "0.1.0".to_owned(),
        principal: principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: sink.clone(),
        is_policy_adapter: false,
        schemas_emitted: vec![switch()],
        schemas_accepted: Vec::new(),
        bus_grants: vec![
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(source_glob.clone()),
                SchemaPattern::Exact(schemas::clock_tick()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(source_glob.clone()),
                SchemaPattern::Exact(totem_adapter_helpers::schemas::timer_finished()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(PathGlob::new(sink_path)?),
                SchemaPattern::Exact(switch()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ],
        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
    };
    manifest.validate()?;

    let filter = RouteFilter::new(
        GrantTarget::PathGlob(source_glob),
        SchemaPattern::Exact(totem_adapter_helpers::schemas::timer_finished()),
    )
    .with_retained(false);

    let emitter = principal.clone();
    let sink_for_reducer = sink.clone();
    let flow = Flow::new(
        manifest,
        filter,
        DeliveryClass::Latest { capacity: 64 },
        move |event: &Event| {
            vec![Event::fact(
                sink_thing,
                sink_for_reducer.clone(),
                switch(),
                json!({ "on": true, "triggered_by": event.id.to_string() }),
                emitter.clone(),
                Origin::Adapter,
            )]
        },
    );

    Ok(Arc::new(flow))
}
