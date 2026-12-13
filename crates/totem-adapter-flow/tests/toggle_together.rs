//! Toggles sent together are decided in the hub, one at a time per device: each flips the
//! device exactly once, even for a device that answers before its new state reaches the bus.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::watch;
use totem_adapter_flow::{
    device_toggle_request_schema_name, DeviceToggleRequest, DeviceToggleResponse,
    FlowEngineAdapter, FlowEngineConfig,
};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, Route, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};

/// Reports its new state before answering, as most integrations do.
const PROMPT: &str = "/home/prompt-lamp";
/// Answers at once and reports its new state a little later.
const LATE: &str = "/home/late-lamp";

/// Toggles sent at once: odd, and below the bus's cap on one sender's pending requests.
const TOGETHER: usize = 41;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn switch() -> SchemaName {
    SchemaName::parse("switch@1").unwrap()
}

/// Two switches that keep their own state and count the changes they are sent.
struct Lamps {
    manifest: AdapterManifest,
    state: Arc<Mutex<[bool; 2]>>,
    sent: Arc<Mutex<Vec<(String, bool)>>>,
    ready: watch::Sender<bool>,
}

impl Lamps {
    fn new() -> Arc<Self> {
        let me = PrincipalId::new("/adapters/lamps").unwrap();
        let own = GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap());
        let mut bus_grants = vec![Grant::new(
            me.clone(),
            BusAction::RegisterSchema,
            GrantTarget::ExactPath(p("/system/bus")),
            SchemaPattern::Exact(switch()),
            GrantEffect::Allow,
            PrincipalId::root(),
        )];
        for action in [BusAction::Receive, BusAction::Emit] {
            bus_grants.push(Grant::new(
                me.clone(),
                action,
                own.clone(),
                SchemaPattern::Exact(switch()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
        }
        Arc::new(Self {
            manifest: AdapterManifest {
                name: "lamps".to_string(),
                version: "0.1.0".to_string(),
                principal: me,
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: p("/home"),
                is_policy_adapter: false,
                schemas_emitted: vec![switch()],
                schemas_accepted: vec![switch()],
                bus_grants,
                sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
            },
            state: Arc::new(Mutex::new([false, false])),
            sent: Arc::new(Mutex::new(Vec::new())),
            ready: watch::channel(false).0,
        })
    }
}

#[async_trait]
impl Adapter for Lamps {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        ctx.register_schema(Schema::new(switch(), json!({ "type": "object" })).with_retained(true))?;
        let mut things = Vec::new();
        for path in [PROMPT, LATE] {
            let thing = ctx.register_thing(p(path), vec![switch()], vec![switch()])?;
            ctx.emit(Event::fact(thing, p(path), switch(), json!({ "on": false }), ctx.principal().clone(), Origin::Adapter))?;
            things.push(thing);
        }
        let subs: Vec<_> = things
            .iter()
            .map(|thing| {
                ctx.subscribe(
                    RouteFilter::new(GrantTarget::Thing(*thing), SchemaPattern::Exact(switch())).with_retained(false),
                    DeliveryClass::Reliable { capacity: 128 },
                )
            })
            .collect();
        // A worker can finish startup before start() subscribes.
        self.ready.send_replace(true);
        loop {
            let delivery = tokio::select! {
                _ = shutdown.changed() => break,
                d = subs[0].recv() => d,
                d = subs[1].recv() => d,
            };
            let Some(delivery) = delivery else { break };
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            let request = delivery.event;
            if !matches!(request.kind, EventKind::Request { .. }) {
                continue;
            }
            let Some(on) = request.payload["on"].as_bool() else { continue };
            let index = usize::from(request.path.as_str() == LATE);
            self.state.lock()[index] = on;
            self.sent.lock().push((request.path.as_str().to_owned(), on));
            let report = Event::fact(things[index], request.path.clone(), switch(), json!({ "on": on }), ctx.principal().clone(), Origin::Adapter);
            let answer = Event::response_to(&request, switch(), json!({ "on": on }), ctx.principal().clone(), Origin::Adapter);
            if index == 0 {
                ctx.emit(report)?;
                ctx.emit(answer)?;
            } else {
                ctx.emit(answer)?;
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = ctx.emit(report);
                });
            }
        }
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn lamps_remember_readiness_when_the_first_subscriber_is_late() {
    let bus = EventBus::new("bus-lamp-startup");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let lamps = Lamps::new();
    let initial = bus.subscribe(Route::observer(
        lamps.manifest().principal.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::ExactPath(p(LATE)), SchemaPattern::Exact(switch())),
        DeliveryClass::Latest { capacity: 1 },
    ));
    supervisor.start_root_adapter(Arc::clone(&lamps) as Arc<dyn Adapter>).unwrap();

    // On this runtime the lamp task cannot yield between its last initial report
    // and publishing readiness. Subscribe only after that entire poll has finished.
    tokio::time::timeout(Duration::from_secs(5), initial.recv())
        .await
        .expect("lamps did not start")
        .expect("initial report");
    assert!(*lamps.ready.subscribe().borrow(), "startup lost the ready signal");
    supervisor.shutdown_all();
}

struct Home {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    lamps: Arc<Lamps>,
}

async fn start(member: &PrincipalId) -> Home {
    let bus = EventBus::new("bus-toggle-together");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    bus.grants().register_principal(member.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                member.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let lamps = Lamps::new();
    supervisor.start_root_adapter(Arc::clone(&lamps) as Arc<dyn Adapter>).unwrap();
    let mut ready = lamps.ready.subscribe();
    while !*ready.borrow() {
        ready.changed().await.unwrap();
    }
    let engine = Arc::new(
        FlowEngineAdapter::new(
            FlowEngineConfig::new()
                .with_manager(PrincipalId::new("/principals/admin").unwrap())
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        )
        .unwrap(),
    );
    // As the hub does: what the engine does because someone asked, it does as them.
    supervisor.bus().grants().allow_acting_for_callers(engine.manifest().principal.clone());
    supervisor.start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>).unwrap();
    engine.wait_ready().await.unwrap();
    Home { bus, supervisor, lamps }
}

async fn toggle(bus: &EventBus, who: &PrincipalId, device: &str) -> DeviceToggleResponse {
    let path = p("/adapters/flow");
    let thing = bus.paths().resolve(&path).unwrap();
    let request = Event::request(
        thing,
        path,
        device_toggle_request_schema_name(),
        serde_json::to_value(DeviceToggleRequest { path: p(device), dry_run:false, expected_id:None }).unwrap(),
        10_000,
        who.clone(),
        Origin::Human,
    );
    let answer = bus.request(request).await.unwrap();
    serde_json::from_value(answer.payload).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn toggles_sent_together_each_flip_the_device_exactly_once() {
    let admin = PrincipalId::new("/principals/admin").unwrap();
    let home = start(&admin).await;
    for device in [PROMPT, LATE] {
        let mut runs = Vec::new();
        for _ in 0..TOGETHER {
            let bus = Arc::clone(&home.bus);
            let admin = admin.clone();
            runs.push(tokio::spawn(async move { toggle(&bus, &admin, device).await }));
        }
        let mut answered_on = 0;
        for run in runs {
            let answer = run.await.unwrap();
            assert!(answer.ok, "{device}: {answer:?}");
            answered_on += usize::from(answer.on == Some(true));
        }
        let sent: Vec<bool> = home.lamps.sent.lock().iter().filter(|(path, _)| path == device).map(|(_, on)| *on).collect();
        let alternating: Vec<bool> = (0..TOGETHER).map(|i| i.is_multiple_of(2)).collect();
        assert_eq!(sent, alternating, "{device} must be sent on, off, on, ... one at a time");
        assert_eq!(answered_on, TOGETHER.div_ceil(2), "{device}: each answer is the state it left");
        let index = usize::from(device == LATE);
        assert!(home.lamps.state.lock()[index], "{device} ends on after {TOGETHER} toggles from off");
    }
    home.supervisor.shutdown_all();
}

#[tokio::test]
async fn someone_who_may_not_use_the_routines_engine_cannot_toggle_through_it() {
    let stranger = PrincipalId::new("/principals/stranger").unwrap();
    let home = start(&stranger).await;
    let answer = toggle(&home.bus, &stranger, PROMPT).await;
    assert!(!answer.ok, "{answer:?}");
    assert_eq!(answer.code.as_deref(), Some("not_allowed"), "{answer:?}");
    assert!(home.lamps.sent.lock().is_empty(), "nothing was sent to the lamp");
    home.supervisor.shutdown_all();
}

