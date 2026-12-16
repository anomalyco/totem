use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::watch;
use wrath_adapter_clock::{
    build_clock_adapter, clock_tick_schema_name, ClockAdapter, ClockConfig, ClockTickPayload,
    TickSchedule,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, Route, RouteFilter, SandboxCapability, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Supervisor,
};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn pg(raw: &str) -> PathGlob {
    PathGlob::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn grant_receive_all(bus: &EventBus, who: &PrincipalId) {
    bus.grants()
        .add_grant(Grant::new(
            who.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
}

#[test]
fn clock_rejects_zero_interval_ms() {
    // Reject via constructor helper.
    assert!(TickSchedule::every("bad", Duration::ZERO).is_err());

    // Reject via direct struct / deserialized config with interval_ms: Some(0).
    let zero_sched = TickSchedule {
        name: "zero".to_string(),
        interval_ms: Some(0),
        emit_on_start: false,
    };
    let err = ClockAdapter::new(ClockConfig::new(vec![zero_sched])).err().unwrap();
    assert!(matches!(err, CoreError::Adapter(_)));
}

#[tokio::test]
async fn clock_adapter_is_cleanly_restartable() {
    let bus = EventBus::new("bus-clock-restart");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let (clock, driver) =
        build_clock_adapter(ClockConfig::new(vec![TickSchedule::manual("step").unwrap()])).unwrap();
    let clock_p = clock.manifest().principal.clone();

    let observer = principal("/observers/restart");
    grant_receive_all(&bus, &observer);
    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/adapters/clock/step")),
            SchemaPattern::Exact(clock_tick_schema_name()),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // First run.
    supervisor
        .start_root_adapter(Arc::clone(&clock) as Arc<dyn Adapter>)
        .unwrap();
    driver.wait_ready().await.unwrap();
    driver.tick("step").await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(1), sub.recv())
        .await
        .unwrap()
        .unwrap()
        .event;
    let first_payload: ClockTickPayload = serde_json::from_value(first.payload).unwrap();
    assert_eq!(first_payload.sequence, 1);

    // Stop while keeping the adapter and its driver alive.
    assert!(supervisor.stop_adapter(&clock_p));
    tokio::time::sleep(Duration::from_millis(30)).await;

    tokio::time::timeout(Duration::from_secs(1), async {
        assert!(driver.tick("step").await.is_err());
        assert!(driver.tick_all().await.is_err());
    })
    .await
    .expect("stopped clock refuses commands promptly");

    // Second run with the SAME Arc<ClockAdapter> instance succeeds cleanly!
    supervisor
        .start_root_adapter(Arc::clone(&clock) as Arc<dyn Adapter>)
        .unwrap();
    driver.wait_ready().await.unwrap();
    driver.tick("step").await.unwrap();
    let second = tokio::time::timeout(Duration::from_secs(1), sub.recv())
        .await
        .unwrap()
        .unwrap()
        .event;
    let second_payload: ClockTickPayload = serde_json::from_value(second.payload).unwrap();
    assert_eq!(second_payload.sequence, 2);
    assert_eq!(second.thing_id, first.thing_id);

    supervisor.shutdown_all();
}

#[tokio::test]
async fn manual_tick_driver_emits_deterministic_ticks_and_sequences() {
    let bus = EventBus::new("bus-clock-manual");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let config = ClockConfig::new(vec![
        TickSchedule::manual("alpha").unwrap(),
        TickSchedule::manual("beta").unwrap(),
    ]);
    let (clock, driver) = build_clock_adapter(config).unwrap();
    supervisor.start_root_adapter(clock).unwrap();
    driver.wait_ready().await.unwrap();

    let observer = principal("/observers/test");
    grant_receive_all(&bus, &observer);

    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(pg("/adapters/clock/**")),
            SchemaPattern::Exact(clock_tick_schema_name()),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let id1 = driver.tick("alpha").await.unwrap();
    let id2 = driver.tick("alpha").await.unwrap();
    let all_ids = driver.tick_all().await.unwrap();
    assert_eq!(all_ids.len(), 2);

    // Unknown schedule returns PathNotFound cleanly.
    let err = driver.tick("missing").await.unwrap_err();
    assert!(matches!(err, CoreError::PathNotFound(_)));

    let mut received = Vec::new();
    for _ in 0..4 {
        let d = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("expected tick")
            .unwrap();
        received.push(d.event);
    }

    assert_eq!(received[0].id, id1);
    assert_eq!(received[1].id, id2);
    assert_eq!(received[2].id, all_ids[0]);
    assert_eq!(received[3].id, all_ids[1]);

    let p0: ClockTickPayload = serde_json::from_value(received[0].payload.clone()).unwrap();
    let p1: ClockTickPayload = serde_json::from_value(received[1].payload.clone()).unwrap();
    let p2: ClockTickPayload = serde_json::from_value(received[2].payload.clone()).unwrap();
    let p3: ClockTickPayload = serde_json::from_value(received[3].payload.clone()).unwrap();

    assert_eq!(p0.schedule, "alpha");
    assert_eq!(p0.sequence, 1);
    assert_eq!(p0.interval_ms, 0);
    assert_eq!(received[0].path, p("/adapters/clock/alpha"));

    assert_eq!(p1.schedule, "alpha");
    assert_eq!(p1.sequence, 2);

    assert_eq!(p2.schedule, "alpha");
    assert_eq!(p2.sequence, 3);

    assert_eq!(p3.schedule, "beta");
    assert_eq!(p3.sequence, 1);
    assert_eq!(received[3].path, p("/adapters/clock/beta"));

    supervisor.shutdown_all();
}

#[tokio::test]
async fn interval_schedule_emits_periodic_ticks_and_stops_cleanly() {
    let bus = EventBus::new("bus-clock-interval");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let config = ClockConfig::new(vec![
        TickSchedule::every("fast", Duration::from_millis(20)).unwrap(),
    ]);
    let (clock, driver) = build_clock_adapter(config).unwrap();
    let clock_principal = clock.manifest().principal.clone();
    supervisor.start_root_adapter(clock).unwrap();
    driver.wait_ready().await.unwrap();

    let observer = principal("/observers/interval");
    grant_receive_all(&bus, &observer);

    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/adapters/clock/fast")),
            SchemaPattern::Exact(clock_tick_schema_name()),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let mut seqs = Vec::new();
    for _ in 0..3 {
        let d = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("expected periodic tick")
            .unwrap();
        let payload: ClockTickPayload = serde_json::from_value(d.event.payload).unwrap();
        assert_eq!(payload.schedule, "fast");
        assert_eq!(payload.interval_ms, 20);
        seqs.push(payload.sequence);
    }

    assert_eq!(seqs, vec![1, 2, 3]);

    // Removing the clock adapter stops periodic ticks cleanly.
    assert!(supervisor.stop_adapter(&clock_principal));
    tokio::time::sleep(Duration::from_millis(40)).await;
    while sub.try_recv().is_some() {}
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(sub.try_recv().is_none(), "no ticks after clock adapter removal");
}

/// Sample scheduled poller Adapter showing that a poll looks like a push:
/// subscribes to `clock.tick@1` and emits standard `reading@1` inbound facts.
struct ScheduledPollerAdapter {
    manifest: AdapterManifest,
    clock_path: Path,
    thing_path: Path,
    samples: Vec<f64>,
    cursor: AtomicUsize,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
}

impl ScheduledPollerAdapter {
    fn new(clock_path: Path, thing_path: Path, samples: Vec<f64>) -> Self {
        let poller_p = principal("/adapters/poller");
        let reading_schema = schema("reading@1");
        let (ready_tx, ready_rx) = watch::channel(false);
        let manifest = AdapterManifest {
            name: "sample-poller".to_string(),
            version: "0.1.0".to_string(),
            principal: poller_p.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/telemetry/polled"),
            is_policy_adapter: false,
            schemas_emitted: vec![reading_schema.clone()],
            schemas_accepted: vec![clock_tick_schema_name()],
            bus_grants: vec![
                Grant::new(
                    poller_p.clone(),
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(p("/system/bus")),
                    SchemaPattern::Exact(reading_schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    poller_p.clone(),
                    BusAction::Receive,
                    GrantTarget::ExactPath(clock_path.clone()),
                    SchemaPattern::Exact(clock_tick_schema_name()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    poller_p,
                    BusAction::Emit,
                    GrantTarget::PathGlob(pg("/telemetry/polled/**")),
                    SchemaPattern::Exact(reading_schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Self {
            manifest,
            clock_path,
            thing_path,
            samples,
            cursor: AtomicUsize::new(0),
            ready_tx,
            ready_rx,
        }
    }

    async fn wait_ready(&self) {
        let mut rx = self.ready_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

#[async_trait]
impl Adapter for ScheduledPollerAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let reading_schema = schema("reading@1");
        ctx.register_schema(Schema::new(
            reading_schema.clone(),
            json!({ "type": "object", "required": ["value", "unit"] }),
        ))?;

        let thing_id = ctx.register_thing(
            self.thing_path.clone(),
            vec![reading_schema.clone()],
            Vec::new(),
        )?;

        let sub = ctx.subscribe_observer(
            RouteFilter::new(
                GrantTarget::ExactPath(self.clock_path.clone()),
                SchemaPattern::Exact(clock_tick_schema_name()),
            ),
            DeliveryClass::Latest { capacity: 16 },
        );
        let _ = self.ready_tx.send(true);

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let idx = self.cursor.fetch_add(1, Ordering::SeqCst);
                    let value = self.samples[idx % self.samples.len()];
                    let derived = Event::derived_from(
                        &delivery.event,
                        thing_id,
                        self.thing_path.clone(),
                        reading_schema.clone(),
                        json!({ "value": value, "unit": "celsius" }),
                        EventKind::Fact,
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    ctx.emit(derived)?;
                }
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn principle_5_poller_driven_by_clock_tick_emits_standard_inbound_events() {
    let bus = EventBus::new("bus-clock-p5");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let clock_config = ClockConfig::new(vec![TickSchedule::manual("poll-5s").unwrap()]);
    let (clock, driver) = build_clock_adapter(clock_config).unwrap();
    supervisor.start_root_adapter(clock).unwrap();
    driver.wait_ready().await.unwrap();

    let poller = Arc::new(ScheduledPollerAdapter::new(
        p("/adapters/clock/poll-5s"),
        p("/telemetry/polled/probe-1"),
        vec![21.5, 22.0],
    ));
    supervisor.start_root_adapter(Arc::clone(&poller) as Arc<dyn Adapter>).unwrap();
    poller.wait_ready().await;

    // Also set up a push emitter on `/telemetry/pushed/probe-2` emitting the exact same schema.
    let pusher_p = principal("/adapters/pusher");
    bus.grants()
        .add_grant(Grant::new(
            pusher_p.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(pg("/telemetry/pushed/**")),
            SchemaPattern::Exact(schema("reading@1")),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let pushed_tid = bus
        .paths()
        .register(p("/telemetry/pushed/probe-2"), vec![schema("reading@1")], vec![])
        .unwrap();

    let consumer = principal("/consumers/aggregator");
    grant_receive_all(&bus, &consumer);
    let sub = bus.subscribe(Route::observer(
        consumer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(pg("/telemetry/**")),
            SchemaPattern::Exact(schema("reading@1")),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // Trigger a polled reading via clock tick and a pushed reading directly.
    let tick_id = driver.tick("poll-5s").await.unwrap();
    bus.emit(Event::fact(
        pushed_tid,
        p("/telemetry/pushed/probe-2"),
        schema("reading@1"),
        json!({ "value": 21.5, "unit": "celsius" }),
        pusher_p,
        Origin::Adapter,
    ))
    .unwrap();

    let ev1 = tokio::time::timeout(Duration::from_secs(1), sub.recv())
        .await
        .expect("expected first reading")
        .unwrap()
        .event;
    let ev2 = tokio::time::timeout(Duration::from_secs(1), sub.recv())
        .await
        .expect("expected second reading")
        .unwrap()
        .event;

    let (polled_ev, pushed_ev) = if ev1.path == p("/telemetry/polled/probe-1") {
        (ev1, ev2)
    } else {
        (ev2, ev1)
    };

    // Both arrive as standard `reading@1` Fact events with identical payload shape.
    assert_eq!(polled_ev.schema, pushed_ev.schema);
    assert_eq!(polled_ev.kind, EventKind::Fact);
    assert_eq!(pushed_ev.kind, EventKind::Fact);
    assert_eq!(polled_ev.payload, pushed_ev.payload);
    // And the polled event preserves its causal link back to the clock tick.
    assert_eq!(polled_ev.causality.caused_by, Some(tick_id));

    supervisor.shutdown_all();
}

#[tokio::test]
async fn pending_ticks_are_bounded_and_shutdown_releases_every_reply() {
    let bus = EventBus::new("clock-queue");
    let supervisor = Supervisor::new(bus);
    let (adapter, driver) =
        build_clock_adapter(ClockConfig::new(vec![TickSchedule::manual("minute").unwrap()])).unwrap();
    supervisor.start_root_adapter(adapter.clone()).unwrap();
    driver.wait_ready().await.unwrap();

    // Poll once without yielding to the receiver on this current-thread runtime.
    let mut pending = Vec::new();
    for _ in 1..wrath_adapter_clock::CLOCK_QUEUE_CAPACITY {
        let mut tick = Box::pin(driver.tick("minute"));
        assert!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(
                std::future::Future::poll(tick.as_mut(), cx).is_pending()
            ))
            .await
        );
        pending.push(tick);
    }
    let mut all = Box::pin(driver.tick_all());
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(
            std::future::Future::poll(all.as_mut(), cx).is_pending()
        ))
        .await
    );
    let refused = tokio::time::timeout(Duration::ZERO, driver.tick("minute"))
        .await
        .expect("a tick past the bound is refused at once, not queued");
    let err = refused.expect_err("a tick past the bound is refused");
    assert!(err.to_string().contains("not sent"), "{err}");
    supervisor.shutdown_all();
    tokio::time::timeout(Duration::from_secs(1), async {
        assert!(all.await.is_err());
        for tick in pending {
            let _ = tick.await;
        }
    })
    .await
    .expect("shutdown releases queued callers");
}

#[tokio::test]
async fn clock_refuses_a_foreign_schedule_thing() {
    let bus = EventBus::new("clock-foreign");
    bus.paths()
        .register_owned(
            p("/adapters/clock/step"),
            vec![clock_tick_schema_name()],
            vec![],
            principal("/adapters/other"),
        )
        .unwrap();
    let supervisor = Supervisor::new(bus);
    let (adapter, _) =
        build_clock_adapter(ClockConfig::new(
            vec![TickSchedule::manual("step").unwrap()],
        ))
        .unwrap();
    let handle = supervisor.start_root_adapter(adapter).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(wrath_core::AdapterStatus::Failed { message }) =
                supervisor.status(&handle.principal)
            {
                assert!(message.contains("does not own"), "{message}");
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("foreign schedule refused at startup");
}
