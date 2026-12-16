//! What a routine at a time of day does around a restart, a missed time, a clock change and a
//! polar day, through the real bus and the routines engine. The clock is driven tick by tick
//! with the times written into each tick. Deferred conditions compare a past tick to the current hour.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use wrath_adapter_flow::{
    flow_list_request_schema_name, EmitAction, FilterPredicate, FlowEngineAdapter,
    FlowEngineConfig, FlowListResponse, FlowSpec, HomeZone, RoutineRun, RoutineStore, RunOutcome,
    SceneSpec, ScheduleMarks, ScriptStep, StateCondition, TimeZoneSpec, TransformSpec, TriggerRoute, VirtualFlowClock,
};
use wrath_core::{
    Adapter, BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget,
    Origin, Path, PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
}

const OWNER: &str = "/adapters/demo";
const CLOCK: &str = "/adapters/clock/minute";
const PORCH: &str = "/home/porch";
const SUN: &str = "/astronomy/sun";

/// The routines engine's storage, in memory, with the marks a hub kept before a restart.
#[derive(Debug)]
struct Kept {
    marks: watch::Sender<Option<ScheduleMarks>>,
    removing: watch::Sender<bool>,
    release: tokio::sync::Semaphore,
    stopped: mpsc::Sender<ScheduleMarks>,
}

impl RoutineStore for Kept {
    fn save_flow(&self, _: &FlowSpec) -> Result<(), String> {
        Ok(())
    }
    fn remove_flow(&self, _: &str) -> Result<(), String> {
        self.removing.send_replace(true);
        tokio::runtime::Handle::current().block_on(async {
            tokio::time::timeout(Duration::from_secs(3), self.release.acquire())
                .await.unwrap().unwrap().forget();
        });
        Ok(())
    }
    fn save_scene(&self, _: &SceneSpec) -> Result<(), String> {
        Ok(())
    }
    fn remove_scene(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn load_schedule_marks(&self) -> Option<ScheduleMarks> {
        self.marks.borrow().clone()
    }
    fn save_schedule_marks(&self, marks: &ScheduleMarks) -> Result<(), String> {
        self.marks.send_replace(Some(marks.clone()));
        if !marks.cut_short.is_empty() {
            let _ = self.stopped.try_send(marks.clone());
        }
        Ok(())
    }
}

struct Hub {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    engine: Arc<FlowEngineAdapter>,
    requests: Arc<Mutex<Vec<Event>>>,
    told: Arc<Mutex<Vec<Value>>>,
    gate: watch::Sender<bool>,
    kept: Arc<Kept>,
    stopped: mpsc::Receiver<ScheduleMarks>,
    /// Routines that listen to the clock.
    clock_flows: u64,
    clock: Arc<VirtualFlowClock>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

fn allow(bus: &EventBus, who: &PrincipalId, action: BusAction) {
    bus.grants()
        .add_grant(Grant::new(
            who.clone(),
            action,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
}

/// A routine that turns the porch on at `hour:minute` in the home's zone.
fn porch_at(hour: u8, minute: u8) -> FlowSpec {
    FlowSpec {
        id: "flow-porch".to_owned(),
        name: Some("Porch light".to_owned()),
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/clock/**").unwrap()),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: vec![FilterPredicate::at_time_local(hour, minute)],
        transform: TransformSpec::Identity,
        condition_mode: Default::default(),
        conditions: Vec::new(),
        emit_actions: vec![EmitAction::EmitRequest {
            target_path: p(PORCH),
            schema: schema("switch@1"),
            deadline_ms: 5_000,
            payload_override: Some(json!({ "on": true })),
            idempotency_key_template: None,
        }],
    }
}

/// A routine that turns the porch on at sunrise.
fn porch_at_sunrise() -> FlowSpec {
    let mut spec = porch_at(0, 0);
    spec.id = "flow-porch-sunrise".to_owned();
    spec.trigger_route = TriggerRoute::new(RouteFilter::new(
        GrantTarget::ExactPath(p(SUN)),
        SchemaPattern::Exact(schema("sun.transition@1")),
    ));
    spec.filter_predicates = vec![FilterPredicate::FieldEquals { pointer: "transition".into(), value: json!("sunrise") }];
    spec
}

/// A hub whose routines engine has `flows`, reads times in `zone`, kept `marks` from before
/// it was stopped, and waits for `started` before any routine acts.
async fn start(flows: Vec<FlowSpec>, zone: &str, marks: Option<ScheduleMarks>, started: bool, porch: bool) -> Hub {
    let bus = EventBus::new("timing-home");
    bus.grants().set_policy_active(true);
    let root = PrincipalId::root();
    let owner = PrincipalId::new(OWNER).unwrap();
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        allow(&bus, &root, action);
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        allow(&bus, &owner, action);
    }
    for name in ["switch@1", "clock.tick@1", "sun@1", "sun.transition@1"] {
        let retained = name == "switch@1" || name == "sun@1";
        bus.schemas().register(Schema::new(schema(name), json!({})).with_retained(retained)).unwrap();
    }
    for (path, family) in [(CLOCK, "clock.tick@1"), (SUN, "sun@1")] {
        bus.paths()
            .register_owned(p(path), vec![schema(family), schema("sun.transition@1")], vec![], owner.clone())
            .unwrap();
    }
    let hub_requests = Arc::new(Mutex::new(Vec::new()));
    let answers = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()), SchemaPattern::Any),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    let answering = Arc::clone(&bus);
    let log = Arc::clone(&hub_requests);
    let answerer = owner.clone();
    tokio::spawn(async move {
        while let Some(delivery) = answers.recv().await {
            let event = delivery.event;
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            if !matches!(event.kind, EventKind::Request { .. }) {
                continue;
            }
            log.lock().push(event.clone());
            let _ = answering.emit(Event::response_to(&event, event.schema.clone(), event.payload.clone(), answerer.clone(), Origin::Adapter));
        }
    });

    let told = Arc::new(Mutex::new(Vec::new()));
    let tells = bus.subscribe(Route::new(
        root.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::ExactPath(p("/adapters/flow")), SchemaPattern::Exact(schema("routine.run@1"))),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    let heard = Arc::clone(&told);
    tokio::spawn(async move {
        while let Some(delivery) = tells.recv().await {
            heard.lock().push(delivery.event.payload.clone());
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
        }
    });

    let clock_flows = flows.iter().filter(|f| f.trigger_route.filter.schema == SchemaPattern::Exact(schema("clock.tick@1"))).count() as u64;
    let (tx, stopped) = mpsc::channel(1);
    let kept = Arc::new(Kept {
        marks: watch::channel(marks).0,
        stopped: tx,
        removing: watch::channel(false).0,
        release: tokio::sync::Semaphore::new(0),
    });
    let (gate, gate_rx) = watch::channel(started);
    let clock = Arc::new(VirtualFlowClock::new());
    let engine = Arc::new(
        FlowEngineAdapter::new(
            FlowEngineConfig::new()
                .with_initial_flows(flows)
                .with_clock(clock.clone())
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
                .with_manager(root.clone())
                .with_store(Arc::clone(&kept) as Arc<dyn RoutineStore>)
                .with_time_zone(HomeZone::named(zone).unwrap())
                .with_start_gate(gate_rx),
        )
        .unwrap(),
    );
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>).unwrap();
    engine.wait_ready().await.unwrap();
    let hub = Hub { bus, supervisor, engine, requests: hub_requests, told, gate, kept, stopped, clock_flows, clock };
    if porch {
        hub.add_porch();
    }
    hub
}

async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::task::yield_now().await;
        }
    }).await.unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

impl Hub {
    /// The porch light's integration registers it.
    fn add_porch(&self) {
        self.bus
            .paths()
            .register_owned(p(PORCH), vec![schema("switch@1")], vec![schema("switch@1")], PrincipalId::new(OWNER).unwrap())
            .unwrap();
    }

    /// The hub has finished starting: its routines start listening.
    async fn open(&self) {
        self.gate.send_replace(true);
        eventually("the routines to listen", || self.engine.stats().flows_listening >= self.clock_flows).await;
    }

    fn porch_requests(&self) -> usize {
        self.requests.lock().iter().filter(|e| e.path.as_str() == PORCH).count()
    }

    fn emit_tick(&self, when: DateTime<Utc>) {
        let clock = self.bus.paths().resolve(&p(CLOCK)).unwrap();
        self.bus
            .emit(Event::fact(
                clock,
                p(CLOCK),
                schema("clock.tick@1"),
                json!({ "schedule": "minute", "interval_ms": 60_000, "sequence": 1, "emitted_at": when.to_rfc3339() }),
                PrincipalId::new(OWNER).unwrap(),
                Origin::Adapter,
            ))
            .unwrap();
    }

    /// One clock tick written at `when`, waited for until the engine has seen it.
    async fn tick(&self, when: DateTime<Utc>) {
        let before = self.engine.stats();
        let started = *self.gate.borrow();
        self.emit_tick(when);
        if started {
            eventually("the routines to see the tick", || {
                let now = self.engine.stats();
                now.events_received >= before.events_received + self.clock_flows
                    && now.clock_ticks > before.clock_ticks
            })
            .await;
        }
    }

    fn sun(&self, payload: Value) {
        let sun = self.bus.paths().resolve(&p(SUN)).unwrap();
        self.bus
            .emit(Event::fact(sun, p(SUN), schema("sun@1"), payload, PrincipalId::new(OWNER).unwrap(), Origin::Adapter))
            .unwrap();
    }

    async fn list(&self) -> FlowListResponse {
        let flow = self.bus.paths().resolve(&p("/adapters/flow")).unwrap();
        let answer = self
            .bus
            .request(Event::request(
                flow,
                p("/adapters/flow"),
                flow_list_request_schema_name(),
                json!({}),
                5_000,
                PrincipalId::root(),
                Origin::Human,
            ))
            .await
            .unwrap();
        serde_json::from_value(answer.payload).unwrap()
    }

    async fn last_run(&self, id: &str) -> Option<RoutineRun> {
        self.list().await.runs.get(id).cloned()
    }

    /// Waits until routine `id` has a last run, and returns it.
    async fn run_of(&self, id: &str) -> RoutineRun {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(run) = self.last_run(id).await {
                    return run;
                }
            }
        }).await.unwrap_or_else(|_| panic!("{id} never recorded a run"))
    }

    fn marks(&self) -> ScheduleMarks {
        self.kept.marks.borrow().clone().unwrap_or_default()
    }
}

#[tokio::test]
async fn restored_routine_listens_before_its_trigger_mounts_and_checks_edits() {
    let trigger = p("/home/button");
    let mut spec = porch_at(0, 0);
    spec.filter_predicates.clear();
    spec.trigger_route = TriggerRoute::new(RouteFilter::new(
        GrantTarget::ExactPath(trigger.clone()),
        SchemaPattern::Exact(schema("switch@1")),
    ));
    let hub = start(vec![spec.clone()], "UTC", None, false, true).await;
    hub.open().await;
    eventually("the restored routine to listen", || hub.engine.stats().flows_listening == 1).await;
    assert!(hub.last_run(&spec.id).await.is_none(), "startup is not a failed run");

    let owner = PrincipalId::new(OWNER).unwrap();
    let button = hub.bus.paths()
        .register_owned(trigger.clone(), vec![schema("switch@1")], vec![], owner.clone())
        .unwrap();
    hub.bus.emit(Event::fact(
        button, trigger, schema("switch@1"), json!({ "on": true }), owner, Origin::Adapter,
    )).unwrap();
    assert_eq!(hub.run_of(&spec.id).await.outcome, RunOutcome::Ran);
    assert_eq!(hub.porch_requests(), 1);

    spec.trigger_route.filter.target = GrantTarget::ExactPath(p("/home/missing"));
    let path = p("/adapters/flow");
    let reply = hub.bus.request(Event::request(
        hub.bus.paths().resolve(&path).unwrap(),
        path,
        wrath_adapter_flow::flow_upsert_request_schema_name(),
        json!({ "spec": spec }),
        5_000,
        PrincipalId::root(),
        Origin::Human,
    )).await.unwrap();
    assert_eq!(reply.payload["ok"], true, "{:?}", reply.payload);
    let warning = hub.run_of(&spec.id).await;
    assert_eq!(warning.outcome, RunOutcome::Failed);
    assert!(warning.summary.contains("/home/missing"));
}

fn kept_through(when: DateTime<Utc>) -> Option<ScheduleMarks> {
    Some(ScheduleMarks { hub_through: Some(when), ..ScheduleMarks::default() })
}

/// A routine gated by a condition on the local time the flow acts: between 22:00 and 23:00
/// where the hub reads its times.
fn porch_between_22_and_23() -> FlowSpec {
    let mut spec = porch_at(0, 0);
    spec.filter_predicates.clear();
    spec.conditions = vec![StateCondition::Time {
        predicate: FilterPredicate::time_window(22, 0, 23, 0, TimeZoneSpec::Local),
    }];
    spec
}

#[tokio::test]
async fn deferred_clock_conditions_check_the_window_when_the_timer_fires() {
    use chrono::Timelike;
    use wrath_adapter_flow::DebounceMode;

    // The tick was inside this window, but the timer fires well outside it, even at midnight.
    let tick = Utc::now() - chrono::Duration::hours(6);
    let hour = tick.hour() as u8;
    let mut hold = porch_at(0, 0);
    hold.filter_predicates.clear();
    hold.conditions.push(StateCondition::Time {
        predicate: FilterPredicate::time_window(hour, 0, (hour + 1) % 24, 0, TimeZoneSpec::Utc),
    });
    let mut debounce = hold.clone();
    debounce.id = "debounced".into();
    debounce.transform = TransformSpec::Debounce {
        window_ms: 1_000, key_pointer: None, mode: DebounceMode::Trailing,
    };
    hold.transform = TransformSpec::Pipeline {
        steps: vec![
            TransformSpec::Hold {
                predicate: Box::new(FilterPredicate::FieldEquals { pointer: "schedule".into(), value: json!("minute") }),
                duration_ms: 1_000, key_pointer: None, retrigger: false,
            },
            TransformSpec::Script { steps: vec![ScriptStep::Delay { ms: 1_000 }] },
        ],
    };
    let hub = start(vec![hold, debounce], "UTC", None, true, true).await;
    hub.tick(tick).await;
    hub.clock.advance_secs(1);
    eventually("both timers to fire", || {
        let stats = hub.engine.stats();
        stats.condition_skips + stats.script_runs_started + hub.porch_requests() as u64 >= 2
    }).await;
    assert_eq!(hub.engine.stats().condition_skips, 2);
    assert_eq!(hub.engine.stats().script_runs_started, 0);
    assert_eq!(hub.porch_requests(), 0);
}

#[tokio::test]
async fn two_hubs_in_different_zones_each_act_at_their_own_local_time() {
    // Both hubs run at once, in one process. 20:00 UTC is 22:00 in Amsterdam and 16:00 in
    // New York; 02:00 UTC is 22:00 in New York the day before and 04:00 in Amsterdam.
    let amsterdam = start(vec![porch_between_22_and_23()], "Europe/Amsterdam", None, true, true).await;
    let new_york = start(vec![porch_between_22_and_23()], "America/New_York", None, true, true).await;

    amsterdam.tick(at(2026, 6, 21, 20, 0, 9)).await;
    new_york.tick(at(2026, 6, 21, 20, 0, 9)).await;
    eventually("the Amsterdam hub to act", || amsterdam.porch_requests() == 1).await;
    new_york.tick(at(2026, 6, 21, 21, 0, 9)).await;
    assert_eq!(new_york.porch_requests(), 0, "16:00 to 17:00 in New York is outside its window");

    new_york.tick(at(2026, 6, 22, 2, 0, 9)).await;
    amsterdam.tick(at(2026, 6, 22, 2, 0, 9)).await;
    eventually("the New York hub to act", || new_york.porch_requests() == 1).await;
    amsterdam.tick(at(2026, 6, 22, 3, 0, 9)).await;
    assert_eq!(amsterdam.porch_requests(), 1, "04:00 to 05:00 in Amsterdam is outside its window");
}

#[tokio::test]
async fn a_routine_due_while_the_hub_starts_waits_for_its_device_and_runs_once() {
    // Stopped at 6:58, started at 7:00, its devices not registered yet.
    let hub = start(vec![porch_at(7, 0)], "UTC", kept_through(at(2026, 12, 5, 6, 58, 9)), false, false).await;
    // The sun asks for a tick as it starts: the routine is due, and its device is not there.
    hub.tick(at(2026, 12, 5, 7, 0, 9)).await;
    assert_eq!(hub.porch_requests(), 0, "nothing acts before the hub has started");
    // The porch light's integration comes up, then the hub has started and ticks.
    hub.add_porch();
    hub.open().await;
    hub.tick(at(2026, 12, 5, 7, 0, 40)).await;
    eventually("the porch to be asked", || hub.porch_requests() == 1).await;
    let run = hub.run_of("flow-porch").await;
    assert_eq!(run.outcome, RunOutcome::Ran, "{run:?}");
    assert_eq!(run.summary, "Ran at 7:00 AM.");
    // The next minute's tick does not run it again.
    hub.tick(at(2026, 12, 5, 7, 1, 9)).await;
    hub.tick(at(2026, 12, 5, 7, 2, 9)).await;
    assert_eq!(hub.porch_requests(), 1, "once for 7:00");
}

#[tokio::test]
async fn a_run_at_its_time_is_told_by_the_hubs_clock_whatever_the_day_it_is_now() {
    // A minute before midnight on a day years away: the run is kept at the clock's time, and
    // its words never say another day.
    let hub = start(vec![porch_at(23, 59)], "UTC", kept_through(at(2031, 3, 1, 23, 58, 9)), true, true).await;
    hub.tick(at(2031, 3, 1, 23, 59, 9)).await;
    eventually("the porch to be asked", || hub.porch_requests() == 1).await;
    let run = hub.run_of("flow-porch").await;
    assert_eq!(run.outcome, RunOutcome::Ran, "{run:?}");
    assert_eq!(run.summary, "Ran at 11:59 PM.");
    assert_eq!(run.at, at(2031, 3, 1, 23, 59, 9));
    assert_eq!(run.due_at, Some(at(2031, 3, 1, 23, 59, 0)));
}

#[tokio::test]
async fn a_time_missed_while_the_hub_was_down_runs_late_within_the_window_and_says_so() {
    let hub = start(vec![porch_at(7, 0)], "Asia/Dhaka", kept_through(at(2026, 12, 5, 0, 50, 9)), true, true).await;
    // 7:00 in Dhaka is 01:00 UTC; the hub is back at 7:10.
    hub.tick(at(2026, 12, 5, 1, 10, 9)).await;
    eventually("the late run", || hub.porch_requests() == 1).await;
    let run = hub.run_of("flow-porch").await;
    assert_eq!(run.outcome, RunOutcome::RanLate);
    assert_eq!(run.summary, "Ran at 7:10 AM instead of 7:00 AM: the hub was not running at 7:00 AM.");
    assert_eq!(run.due_at, Some(at(2026, 12, 5, 1, 0, 0)));
    eventually("the activity to be told", || !hub.told.lock().is_empty()).await;
    let told = hub.told.lock()[0].clone();
    assert_eq!(told["routine_name"], json!("Porch light"));
    assert_eq!(told["outcome"], json!("ran_late"));
    hub.tick(at(2026, 12, 5, 1, 11, 9)).await;
    assert_eq!(hub.porch_requests(), 1);
}

#[tokio::test]
async fn a_time_missed_too_long_ago_is_recorded_as_missed_and_not_run() {
    let hub = start(vec![porch_at(7, 0)], "UTC", kept_through(at(2026, 12, 5, 6, 0, 9)), true, true).await;
    hub.tick(at(2026, 12, 5, 8, 0, 9)).await;
    let run = hub.run_of("flow-porch").await;
    assert_eq!(run.outcome, RunOutcome::Missed);
    assert_eq!(run.summary, "Didn't run at 7:00 AM: the hub was not running then. It runs at its next time.");
    assert_eq!(hub.porch_requests(), 0);
    eventually("the activity to be told", || !hub.told.lock().is_empty()).await;
    assert_eq!(hub.told.lock()[0]["outcome"], json!("missed"));
}

#[tokio::test]
async fn a_time_already_handled_before_a_restart_never_runs_again() {
    // It ran at 7:00:52, and the hub restarted at 7:00:59.
    let mut marks = ScheduleMarks { hub_through: Some(at(2026, 12, 5, 6, 59, 52)), ..ScheduleMarks::default() };
    assert!(marks.claim("flow-porch", at(2026, 12, 5, 7, 0, 52)));
    let hub = start(vec![porch_at(7, 0)], "UTC", Some(marks), true, true).await;
    hub.tick(at(2026, 12, 5, 7, 0, 59)).await;
    hub.tick(at(2026, 12, 5, 7, 1, 59)).await;
    assert_eq!(hub.porch_requests(), 0, "7:00 was already handled");
    assert!(hub.last_run("flow-porch").await.is_none());
}

#[tokio::test]
async fn the_times_a_running_hub_has_seen_are_kept_for_the_next_start() {
    let hub = start(vec![porch_at(7, 0)], "UTC", kept_through(at(2026, 12, 5, 6, 50, 9)), true, true).await;
    hub.tick(at(2026, 12, 5, 6, 59, 9)).await;
    hub.tick(at(2026, 12, 5, 7, 0, 9)).await;
    eventually("the porch to be asked", || hub.porch_requests() == 1).await;
    hub.tick(at(2026, 12, 5, 7, 1, 9)).await;
    let marks = hub.marks();
    assert_eq!(marks.handled.get("flow-porch"), Some(&at(2026, 12, 5, 7, 0, 0)));
    assert_eq!(marks.hub_through, Some(at(2026, 12, 5, 7, 0, 9)), "up to the tick before the last");
}

#[tokio::test]
async fn a_routine_whose_device_never_came_is_recorded_as_failed_with_why() {
    // The bounded wait passed and the porch light's integration still has not come up.
    let hub = start(vec![porch_at(7, 0)], "UTC", kept_through(at(2026, 12, 5, 6, 59, 9)), true, false).await;
    hub.tick(at(2026, 12, 5, 7, 0, 9)).await;
    let run = hub.run_of("flow-porch").await;
    assert_eq!(run.outcome, RunOutcome::Failed);
    assert_eq!(
        run.summary,
        "Didn't finish at 7:00 AM: a device it changes is not in the hub (/home/porch), so that step was not done."
    );
    eventually("the activity to be told", || !hub.told.lock().is_empty()).await;
    assert_eq!(hub.told.lock()[0]["outcome"], json!("failed"));
}

#[tokio::test]
async fn a_routine_at_2_30_runs_once_on_the_nights_the_clocks_change() {
    let hub = start(vec![porch_at(2, 30)], "Europe/Amsterdam", None, true, true).await;
    // 29 March 2026: 02:00 becomes 03:00 at 01:00 UTC, so 2:30 does not happen. Ticks every
    // minute from 00:20 to 01:40 UTC (1:20 to 3:40 local).
    for minute in 0..80 {
        hub.tick(at(2026, 3, 29, 0, 20, 9) + chrono::Duration::minutes(minute)).await;
    }
    eventually("the run at the jump", || hub.porch_requests() == 1).await;
    let run = hub.run_of("flow-porch").await;
    assert_eq!(run.outcome, RunOutcome::RanLate);
    assert_eq!(run.summary, "Ran at 3:00 AM: 2:30 AM did not happen today because the clocks went forward.");
    assert_eq!(run.due_at, Some(at(2026, 3, 29, 1, 0, 0)));

    // 25 October 2026: 03:00 becomes 02:00 at 01:00 UTC, so 2:30 happens twice (00:30 and
    // 01:30 UTC). It runs the first time only.
    for minute in 0..80 {
        hub.tick(at(2026, 10, 25, 0, 20, 9) + chrono::Duration::minutes(minute)).await;
    }
    eventually("the run on the night the clocks go back", || hub.porch_requests() == 2).await;
    let run = hub.run_of("flow-porch").await;
    assert_eq!(run.due_at, Some(at(2026, 10, 25, 0, 30, 0)));
    assert_eq!(hub.porch_requests(), 2, "once each night");
}

#[tokio::test]
async fn a_sunrise_routine_in_a_polar_night_is_recorded_as_not_happening_today_once() {
    let hub = start(vec![porch_at_sunrise()], "UTC", None, true, true).await;
    hub.sun(json!({ "elevation": -22.4, "azimuth": 10.0, "above_horizon": false, "today": "no_sunrise" }));
    let run = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            hub.tick(at(2026, 12, 21, 12, 0, 9)).await;
            if let Some(run) = hub.last_run("flow-porch-sunrise").await {
                break run;
            }
        }
    }).await.unwrap();
    assert_eq!(run.outcome, RunOutcome::NotToday);
    assert_eq!(run.summary, "Won't run today: the sun does not rise here today.");
    hub.tick(at(2026, 12, 21, 12, 1, 9)).await;
    hub.tick(at(2026, 12, 21, 12, 2, 9)).await;
    eventually("the activity to be told", || !hub.told.lock().is_empty()).await;
    assert_eq!(hub.told.lock().len(), 1, "told once a day");
    assert_eq!(hub.porch_requests(), 0);
}

#[tokio::test]
async fn shutdown_keeps_all_waiting_runs_together_after_their_claims() {
    let flows = ["first", "second"].map(|id| {
        let mut spec = porch_at(7, 0);
        spec.id = id.to_owned();
        spec.transform = TransformSpec::Script { steps: vec![ScriptStep::Delay { ms: 60_000 }] };
        spec
    });
    let mut hub = start(flows.into(), "UTC", None, true, true).await;
    hub.tick(at(2026, 12, 5, 7, 0, 9)).await;
    eventually("both waiting runs", || hub.engine.stats().script_runs_started == 2).await;
    assert!(hub.list().await.runs.is_empty());
    assert_eq!(hub.marks().handled.len(), 2);
    hub.supervisor.shutdown_all();
    let kept = tokio::time::timeout(Duration::from_secs(2), hub.stopped.recv()).await.unwrap().unwrap();
    assert_eq!(kept.cut_short.keys().collect::<Vec<_>>(), ["first", "second"]);
    assert_eq!(kept.handled, hub.marks().handled);
    assert_eq!(hub.porch_requests(), 0);
}

#[tokio::test]
async fn a_queued_claim_cannot_run_after_removal() {
    let hub = start(vec![porch_at(7, 0)], "UTC", None, true, true).await;
    hub.open().await;
    let path = p("/adapters/flow");
    let remove = hub.bus.request(Event::request(
        hub.bus.paths().resolve(&path).unwrap(), path,
        wrath_adapter_flow::flow_remove_request_schema_name(), json!({"id": "flow-porch"}),
        5_000, PrincipalId::root(), Origin::Human,
    ));
    let (answer, ()) = tokio::join!(remove, async {
        eventually("removal write", || *hub.kept.removing.borrow()).await;
        hub.emit_tick(at(2026, 12, 5, 7, 0, 9));
        eventually("queued claim", || hub.engine.stats().events_received == 1).await;
        hub.kept.release.add_permits(1);
    });
    assert_eq!(answer.unwrap().payload["removed"], true);
    assert!(!hub.marks().handled.contains_key("flow-porch"));
    assert_eq!(hub.porch_requests(), 0);
}
