//! The engine's loop on a real bus: a request never waits behind a slow poll, a tick ends after
//! two timeouts, and a cloud plugin answers from its command when it does not confirm.

mod hub;
mod support;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::json;
use support::*;
use wrath_plugin_host::engine::PluginAdapter;
use wrath_plugin_host::kv::MemoryKv;
use wrath_plugin_host::manifest::PluginManifest;
use wrath_plugin_host::transport::{Reply, Transport, TransportError, Wire};

const WAIT: Duration = Duration::from_secs(3);

#[tokio::test]
async fn js_can_publish_a_dated_energy_price() {
    let derived = derive_local("wiz", &[
        ("broadcast = true", "broadcast = false"),
        ("plug = [\"switch\"]", "spot = [\"energy_price\"]"),
    ]);
    let codec = wrath_plugin_host::PsychoScriptCodec::compile(r#"
        function identify() { return [{id: "market", profile: "spot"}]; }
        function decodeState() { return {energy_price: {
            start: "2026-01-15T10:00:00Z", end: "2026-01-15T10:15:00Z",
            currency: "EUR", import_price_per_kwh: -0.05, export_price_per_kwh: 0.01
        }}; }
        function encodeCommand() { return null; }
    "#, &derived).unwrap();
    let (adapter, ticks) = PluginAdapter::new(
        derived, "0.1.0", Arc::new(codec),
        Script::new(|_| Ok(Reply::Datagram(b"{}".to_vec()))),
        Arc::new(MemoryKv::new()),
        vec![wrath_plugin_host::engine::Target::new("Loop", "127.0.0.1")],
    ).unwrap().with_clock(hub::clock()).with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    ticks.tick().await;
    ticks.tick().await;
    let event = harness.next_fact_matching("/wiz/market", hub::schema("energy_price@1"), WAIT).await.unwrap();
    assert_eq!(event.payload["import_price_per_kwh"], -0.05);
}

/// A WiZ bulb whose next poll hangs until the engine drops it.
struct Gate {
    bulb: Mutex<FakeWiz>,
    hold_next_poll: AtomicBool,
    held: AtomicUsize,
}

#[async_trait]
impl Transport for Gate {
    async fn exchange(&self, wire: &Wire, _timeout: Duration) -> Result<Reply, TransportError> {
        let Wire::Datagram { payload, .. } = wire else {
            unreachable!()
        };
        let poll = payload.windows(8).any(|w| w == b"getPilot");
        if poll && self.hold_next_poll.swap(false, Ordering::SeqCst) {
            self.held.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        Ok(Reply::Datagram(self.bulb.lock().answer(payload).unwrap()))
    }

    async fn broadcast(
        &self,
        _port: u16,
        _payload: &[u8],
        _wait: Duration,
    ) -> Result<Vec<(String, Vec<u8>)>, TransportError> {
        Ok(vec![(
            "192.168.1.10".to_string(),
            self.bulb.lock().config(),
        )])
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_served_while_a_poll_hangs() {
    let gate = Arc::new(Gate {
        bulb: Mutex::new(FakeWiz::new("a8bb50000001", "ESP01_SHRGB_03")),
        hold_next_poll: AtomicBool::new(false),
        held: AtomicUsize::new(0),
    });
    let (adapter, ticks) = PluginAdapter::new(
        derive_local("wiz", &[]),
        "0.1.0",
        Arc::new(WizCodec::default()),
        gate.clone(),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    ticks.tick().await;
    harness
        .next_fact_matching("/wiz/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();

    gate.hold_next_poll.store(true, Ordering::SeqCst);
    let tick_done = ticks.start();
    while gate.held.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let answer = harness
        .request(
            "/wiz/a8bb50000001",
            hub::schema("switch@1"),
            json!({"on": true}),
        )
        .await
        .unwrap();
    assert_eq!(
        answer.payload,
        json!({"on": true}),
        "served while the poll still hangs"
    );
    tokio::time::timeout(WAIT, tick_done)
        .await
        .expect("the tick ends: its poll was dropped")
        .unwrap();
    assert!(gate.bulb.lock().on);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tick_ends_after_two_timeouts_and_the_rest_go_first_next_time() {
    let hosts = [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12",
        "192.168.1.13",
    ];
    let script = Script::new(|_| Err(TransportError::Timeout)).with_broadcast(move |_| {
        hosts
            .iter()
            .enumerate()
            .map(|(i, h)| {
                (
                    h.to_string(),
                    FakeWiz::new(&format!("a8bb5000000{i}"), "ESP01_SHRGB_03").config(),
                )
            })
            .collect()
    });
    let (adapter, ticks) = PluginAdapter::new(
        derive_local("wiz", &[]),
        "0.1.0",
        Arc::new(WizCodec::default()),
        script.clone(),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    ticks.tick().await;
    let polled = |sent: Vec<Wire>| -> Vec<String> {
        sent.into_iter()
            .map(|w| match w {
                Wire::Datagram { host, .. } => host,
                other => panic!("{other:?}"),
            })
            .collect()
    };
    script.take_sent();
    ticks.tick().await;
    assert_eq!(
        polled(script.take_sent()),
        vec!["192.168.1.10", "192.168.1.11"],
        "two timeouts end the tick"
    );
    ticks.tick().await;
    assert_eq!(
        polled(script.take_sent()),
        vec!["192.168.1.12", "192.168.1.13"],
        "the skipped ones go first"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn govee_answers_from_the_command_and_reports_an_offline_light() {
    let control = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&control);
    let script = Script::new(move |wire| {
        let (path, _) = http_parts(wire);
        match path.as_str() {
            "/router/api/v1/user/devices" => ok_json(
                &json!({"data": [{"sku": "H6008", "device": "AA:BB", "deviceName": "Desk", "capabilities": [{"instance": "powerSwitch"}, {"instance": "brightness"}]}]}),
            ),
            "/router/api/v1/device/state" => ok_json(
                &json!({"payload": {"capabilities": [{"instance": "powerSwitch", "state": {"value": 1}}, {"instance": "online", "state": {"value": false}}]}}),
            ),
            "/router/api/v1/device/control" => {
                seen.lock().push(wire.clone());
                ok_json(&json!({"code": 200}))
            }
            other => panic!("{other}"),
        }
    });
    let derived = PluginManifest::parse(&fixture("govee-cloud"))
        .unwrap()
        .derive()
        .unwrap();
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        Arc::new(GoveeCodec),
        script,
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    ticks.tick().await;
    ticks.tick().await;
    let down = harness
        .next_fact_matching("/govee-cloud/aa-bb", hub::schema("availability@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(down.payload, json!({"status": "down"}));

    let answer = harness
        .request(
            "/govee-cloud/aa-bb",
            hub::schema("brightness@1"),
            json!({"level": 0.3}),
        )
        .await
        .unwrap();
    assert_eq!(
        answer.payload,
        json!({"level": 0.3}),
        "confirm is off: the command is the answer"
    );
    let control = control.lock();
    let Wire::Http { headers, url, .. } = &control[0] else {
        unreachable!()
    };
    assert_eq!(
        url,
        "https://openapi.api.govee.com/router/api/v1/device/control"
    );
    assert!(
        headers.contains(&("Govee-API-Key".to_string(), "secret://api_key".to_string())),
        "the broker injects the key; the engine never holds it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assistant_request_preserves_taint_and_causality_on_confirmed_fact() {
    use wrath_core::{
        BusAction, Event, Origin, Path, PrincipalKind, Provenance, SchemaPattern, SubscriberClass,
        DEFAULT_HOP_COUNT,
    };

    let gate = Arc::new(Gate {
        bulb: Mutex::new(FakeWiz::new("a8bb50000001", "ESP01_SHRGB_03")),
        hold_next_poll: AtomicBool::new(false),
        held: AtomicUsize::new(0),
    });
    let (adapter, ticks) = PluginAdapter::new(
        derive_local("wiz", &[]),
        "0.1.0",
        Arc::new(WizCodec::default()),
        gate.clone(),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    ticks.tick().await;
    harness
        .next_fact_matching("/wiz/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();

    let agent = harness
        .register_principal(
            "/principals/assistant",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .unwrap();
    harness
        .allow(&agent, BusAction::Request, "/wiz/**", SchemaPattern::Any)
        .unwrap();
    harness
        .allow(&agent, BusAction::Receive, "/wiz/**", SchemaPattern::Any)
        .unwrap();

    let path = Path::new("/wiz/a8bb50000001").unwrap();
    let thing_id = harness.bus().paths().resolve(&path).unwrap();

    // Turn on via an LLM-derived request (Decision 0010: FollowsFromAssistant).
    let request = Event::request(
        thing_id,
        path.clone(),
        hub::schema("switch@1"),
        json!({"on": true}),
        3_000,
        agent.clone(),
        Origin::LlmDerived,
    );
    assert!(request.provenance().llm_derived);
    let request_id = request.id;
    let trace_id = request.causality.trace_id;

    harness.drain_events();
    let answer = harness.bus().request(request).await.unwrap();
    assert_eq!(answer.payload, json!({"on": true}));

    let fact = harness
        .next_fact_matching("/wiz/a8bb50000001", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(fact.payload, json!({"on": true}));
    assert!(
        fact.provenance().llm_derived,
        "confirmed switch@1 Fact must preserve llm_derived taint from its originating Request"
    );
    assert_eq!(
        fact.causality.caused_by,
        Some(request_id),
        "confirmed switch@1 Fact must link caused_by to its originating Request"
    );
    assert_eq!(
        fact.causality.trace_id, trace_id,
        "confirmed switch@1 Fact must preserve trace_id from its originating Request"
    );
    assert!(
        fact.causality.hop_count < DEFAULT_HOP_COUNT,
        "confirmed switch@1 Fact must preserve decremented hop_count"
    );

    // External taint follows the assistant's rejected change, never a new command.
    let mut tainted_request = Event::request(
        thing_id,
        path,
        hub::schema("switch@1"),
        json!({"on": false}),
        3_000,
        agent,
        Origin::LlmDerived,
    );
    tainted_request.inherit_taint(&Provenance {
        origin: Origin::LlmDerived,
        tainted_by_external: true,
        llm_derived: true,
    });
    let clean = Event::request(thing_id, tainted_request.path.clone(), tainted_request.schema.clone(),
        tainted_request.payload.clone(), 3_000, tainted_request.emitter.clone(), Origin::LlmDerived);
    harness.drain_events();
    let rejected = harness.bus().request(tainted_request.clone()).await.unwrap();
    assert!(matches!(rejected.kind, wrath_core::EventKind::Rejection {
        reason: wrath_core::RejectionReason::Denied { .. }, ..
    }));
    assert!(rejected.provenance().llm_derived && rejected.provenance().tainted_by_external);
    assert_eq!(rejected.causality.caused_by, Some(tainted_request.id));
    assert_eq!(rejected.causality.trace_id, tainted_request.causality.trace_id);
    assert!(gate.bulb.lock().on);
    let clean_id = clean.id;
    let clean_trace = clean.causality.trace_id;
    let answer2 = harness.bus().request(clean).await.unwrap();
    assert_eq!(answer2.payload, json!({"on": false}));

    let fact2 = harness
        .next_fact_matching("/wiz/a8bb50000001", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(fact2.payload, json!({"on": false}));
    assert!(fact2.provenance().llm_derived);
    assert!(!fact2.provenance().tainted_by_external);
    assert_eq!(fact2.causality.caused_by, Some(clean_id));
    assert_eq!(fact2.causality.trace_id, clean_trace);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assistant_request_preserves_taint_and_causality_when_confirm_is_false() {
    use wrath_core::{
        BusAction, Event, Origin, Path, PrincipalKind, Provenance, SchemaPattern, SubscriberClass,
        DEFAULT_HOP_COUNT,
    };

    #[derive(Clone)]
    struct CloudState {
        on: bool,
        brightness: u64,
        /// When set, the next state poll returns this stale switch value before applying `on`.
        stale_on_polls: usize,
    }

    let state = Arc::new(Mutex::new(CloudState {
        on: false,
        brightness: 20,
        stale_on_polls: 0,
    }));
    let cloud = Arc::clone(&state);
    let script = Script::new(move |wire| {
        let (path, _) = http_parts(wire);
        match path.as_str() {
            "/router/api/v1/user/devices" => ok_json(&json!({
                "data": [{
                    "sku": "H6008",
                    "device": "AA:BB",
                    "deviceName": "Desk",
                    "capabilities": [
                        { "instance": "powerSwitch" },
                        { "instance": "brightness" }
                    ]
                }]
            })),
            "/router/api/v1/device/state" => {
                let mut s = cloud.lock();
                let reported_on = if s.stale_on_polls > 0 {
                    s.stale_on_polls -= 1;
                    !s.on
                } else {
                    s.on
                };
                ok_json(&json!({
                    "payload": {
                        "capabilities": [
                            { "instance": "online", "state": { "value": true } },
                            { "instance": "powerSwitch", "state": { "value": u8::from(reported_on) } },
                            { "instance": "brightness", "state": { "value": s.brightness } }
                        ]
                    }
                }))
            }
            "/router/api/v1/device/control" => {
                let Wire::Http {
                    body: Some(body), ..
                } = wire
                else {
                    unreachable!()
                };
                let body: serde_json::Value = serde_json::from_slice(body).unwrap();
                let mut s = cloud.lock();
                match body
                    .pointer("/payload/capability/instance")
                    .and_then(|v| v.as_str())
                {
                    Some("powerSwitch") => {
                        s.on = body.pointer("/payload/capability/value") == Some(&json!(1));
                    }
                    Some("brightness") => {
                        if let Some(level) = body
                            .pointer("/payload/capability/value")
                            .and_then(|v| v.as_f64())
                        {
                            s.brightness = level.round() as u64;
                            // Setting brightness on an off light turns it on as a side effect.
                            s.on = true;
                        }
                    }
                    other => panic!("unexpected capability: {other:?}"),
                }
                ok_json(&json!({ "code": 200 }))
            }
            other => panic!("{other}"),
        }
    });

    let derived = PluginManifest::parse(&fixture("govee-cloud"))
        .unwrap()
        .derive()
        .unwrap();
    assert!(!derived.poll.confirm, "govee-cloud has confirm = false");
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        Arc::new(GoveeCodec),
        script,
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    // Discovery + initial poll so baseline state is switch=false, brightness=0.2.
    ticks.tick().await;
    ticks.tick().await;
    let initial = harness
        .next_fact_matching("/govee-cloud/aa-bb", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(initial.payload, json!({ "on": false }));

    let agent = harness
        .register_principal(
            "/principals/assistant",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .unwrap();
    harness
        .allow(
            &agent,
            BusAction::Request,
            "/govee-cloud/**",
            SchemaPattern::Any,
        )
        .unwrap();
    harness
        .allow(
            &agent,
            BusAction::Receive,
            "/govee-cloud/**",
            SchemaPattern::Any,
        )
        .unwrap();

    let path = Path::new("/govee-cloud/aa-bb").unwrap();
    let thing_id = harness.bus().paths().resolve(&path).unwrap();

    // 1. Assistant turns switch on with confirm = false and one tick of cloud lag.
    state.lock().stale_on_polls = 1;
    let request = Event::request(
        thing_id,
        path.clone(),
        hub::schema("switch@1"),
        json!({ "on": true }),
        3_000,
        agent.clone(),
        Origin::LlmDerived,
    );
    let request_id = request.id;
    let trace_id = request.causality.trace_id;

    harness.drain_events();
    let answer = harness.bus().request(request).await.unwrap();
    assert_eq!(answer.payload, json!({ "on": true }));

    // First poll still returns stale switch=false (deduped); second poll observes switch=true.
    ticks.tick().await;
    ticks.tick().await;

    let fact = harness
        .next_fact_matching("/govee-cloud/aa-bb", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(fact.payload, json!({ "on": true }));
    assert!(
        fact.provenance().llm_derived,
        "polled switch@1 Fact after confirm=false Request must preserve llm_derived"
    );
    assert_eq!(
        fact.causality.caused_by,
        Some(request_id),
        "polled switch@1 Fact after confirm=false Request must link caused_by"
    );
    assert_eq!(
        fact.causality.trace_id, trace_id,
        "polled switch@1 Fact after confirm=false Request must preserve trace_id"
    );
    assert!(
        fact.causality.hop_count < DEFAULT_HOP_COUNT,
        "polled switch@1 Fact after confirm=false Request must preserve decremented hop_count"
    );

    // 2. Once observed, an unrelated physical state change later is clean (not spuriously tainted).
    harness.drain_events();
    state.lock().on = false;
    ticks.tick().await;

    let manual_off = harness
        .next_fact_matching("/govee-cloud/aa-bb", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(manual_off.payload, json!({ "on": false }));
    assert!(
        !manual_off.provenance().llm_derived,
        "unrelated later physical change must not inherit consumed pending cause"
    );
    assert!(!manual_off.provenance().tainted_by_external);
    assert_eq!(manual_off.causality.caused_by, None);

    // 3. Refuse the tainted command before either effect. A subsequent clean
    // command must still preserve causality on both affected traits.
    let mut tainted_request = Event::request(
        thing_id,
        path,
        hub::schema("brightness@1"),
        json!({ "level": 0.5 }),
        3_000,
        agent,
        Origin::LlmDerived,
    );
    tainted_request.inherit_taint(&Provenance {
        origin: Origin::LlmDerived,
        tainted_by_external: true,
        llm_derived: true,
    });
    let clean = Event::request(thing_id, tainted_request.path.clone(), tainted_request.schema.clone(),
        tainted_request.payload.clone(), 3_000, tainted_request.emitter.clone(), Origin::LlmDerived);
    harness.drain_events();
    let rejected = harness.bus().request(tainted_request.clone()).await.unwrap();
    assert!(matches!(rejected.kind, wrath_core::EventKind::Rejection {
        reason: wrath_core::RejectionReason::Denied { .. }, ..
    }));
    assert!(rejected.provenance().llm_derived && rejected.provenance().tainted_by_external);
    assert_eq!(rejected.causality.caused_by, Some(tainted_request.id));
    assert_eq!(rejected.causality.trace_id, tainted_request.causality.trace_id);
    assert!(!state.lock().on);
    let clean_id = clean.id;
    let clean_trace = clean.causality.trace_id;
    let answer2 = harness.bus().request(clean).await.unwrap();
    assert_eq!(answer2.payload, json!({ "level": 0.5 }));
    ticks.tick().await;

    let brightness_fact = harness
        .next_fact_matching("/govee-cloud/aa-bb", hub::schema("brightness@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(brightness_fact.payload, json!({ "level": 0.5 }));
    assert!(brightness_fact.provenance().llm_derived);
    assert!(!brightness_fact.provenance().tainted_by_external);
    assert_eq!(brightness_fact.causality.caused_by, Some(clean_id));
    assert_eq!(brightness_fact.causality.trace_id, clean_trace);
    assert!(brightness_fact.causality.hop_count < DEFAULT_HOP_COUNT);

    let side_effect_switch = harness
        .next_fact_matching("/govee-cloud/aa-bb", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(side_effect_switch.payload, json!({ "on": true }));
    assert!(side_effect_switch.provenance().llm_derived);
    assert!(!side_effect_switch.provenance().tainted_by_external);
    assert_eq!(side_effect_switch.causality.caused_by, Some(clean_id));
    assert_eq!(side_effect_switch.causality.trace_id, clean_trace);
    assert!(side_effect_switch.causality.hop_count < DEFAULT_HOP_COUNT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moving_trait_settle_reads_preserve_causality_and_provenance() {
    use wrath_core::{
        BusAction, Event, Origin, Path, PrincipalKind, Provenance, SchemaPattern, SubscriberClass,
        DEFAULT_HOP_COUNT,
    };
    use wrath_plugin_host::engine::Target;

    let shelly = Arc::new(Mutex::new(FakeShelly::new("a8032ab1")));
    let lab = Arc::clone(&shelly);
    let script = Script::new(move |wire| {
        let (path, query) = http_parts(wire);
        let method = path.strip_prefix("/rpc/").unwrap_or(&path);
        ok_json(&lab.lock().rpc(method, &query))
    });

    let (adapter, ticks) = PluginAdapter::new(
        derive_local("shelly", &[]),
        "0.1.0",
        Arc::new(ShellyCodec),
        script,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Hall", "192.168.1.30")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    // Discovery + initial poll.
    ticks.tick().await;
    ticks.tick().await;
    let initial = harness
        .next_fact_matching("/shelly/a8032ab1-cover0", hub::schema("cover@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(
        initial.payload,
        json!({ "state": "closed", "position": 0.0 })
    );

    let owner = harness
        .register_principal(
            "/principals/owner",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .allow(&owner, BusAction::Request, "/shelly/**", SchemaPattern::Any)
        .unwrap();
    harness
        .allow(&owner, BusAction::Receive, "/shelly/**", SchemaPattern::Any)
        .unwrap();

    let path = Path::new("/shelly/a8032ab1-cover0").unwrap();
    let thing_id = harness.bus().paths().resolve(&path).unwrap();

    let mut request = Event::request(
        thing_id,
        path,
        hub::schema("cover@1"),
        json!({ "position": 1.0 }),
        3_000,
        owner,
        Origin::Human,
    );
    request.inherit_taint(&Provenance {
        origin: Origin::Human,
        tainted_by_external: true,
        llm_derived: false,
    });
    let request_id = request.id;
    let trace_id = request.causality.trace_id;

    harness.drain_events();
    let answer = harness.bus().request(request).await.unwrap();
    assert_eq!(
        answer.payload,
        json!({ "state": "opening", "position": 0.0 })
    );

    let moving = harness
        .next_fact_matching("/shelly/a8032ab1-cover0", hub::schema("cover@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(
        moving.payload,
        json!({ "state": "opening", "position": 0.0 })
    );
    assert!(moving.provenance().tainted_by_external);
    assert_eq!(moving.causality.caused_by, Some(request_id));
    assert_eq!(moving.causality.trace_id, trace_id);
    assert!(moving.causality.hop_count < DEFAULT_HOP_COUNT);

    // Subsequent settle poll arrives at target and must still preserve causality and provenance.
    harness.drain_events();
    shelly.lock().settle();
    ticks.tick().await;

    let settled = harness
        .next_fact_matching("/shelly/a8032ab1-cover0", hub::schema("cover@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(settled.payload, json!({ "state": "open", "position": 1.0 }));
    assert!(settled.provenance().tainted_by_external);
    assert_eq!(settled.causality.caused_by, Some(request_id));
    assert_eq!(settled.causality.trace_id, trace_id);
    assert!(settled.causality.hop_count < DEFAULT_HOP_COUNT);

    // After settling completes, a later manual change has no stale pending cause.
    harness.drain_events();
    {
        let mut s = shelly.lock();
        s.cover_pos = 0;
        s.cover_state = "closed".into();
    }
    ticks.tick().await;

    let manual = harness
        .next_fact_matching("/shelly/a8032ab1-cover0", hub::schema("cover@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(
        manual.payload,
        json!({ "state": "closed", "position": 0.0 })
    );
    assert!(!manual.provenance().tainted_by_external);
    assert_eq!(manual.causality.caused_by, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_codec_timeouts_surface_degraded_health_and_recover_on_success() {
    use wrath_core::SchemaName;
    use wrath_plugin_host::codec::{
        CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device, FactMap, Found,
    };
    use wrath_plugin_host::engine::Target;
    use wrath_plugin_host::psychoscript::PsychoScriptCodec;

    struct SwitchableCodec {
        fail: Arc<AtomicBool>,
        broken: PsychoScriptCodec,
        good: WizCodec,
    }

    impl CodecRunner for SwitchableCodec {
        fn identify(&self, reply: &[u8], ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
            if self.fail.load(Ordering::SeqCst) {
                self.broken.identify(reply, ctx)
            } else {
                self.good.identify(reply, ctx)
            }
        }

        fn poll_request(&self, dev: &Device, ctx: &CodecContext) -> Option<CodecRequest> {
            self.good.poll_request(dev, ctx)
        }

        fn decode_state(
            &self,
            dev: &Device,
            reply: &[u8],
            ctx: &CodecContext,
        ) -> Result<FactMap, CodecError> {
            if self.fail.load(Ordering::SeqCst) {
                self.broken.decode_state(dev, reply, ctx)
            } else {
                self.good.decode_state(dev, reply, ctx)
            }
        }

        fn encode_command(
            &self,
            dev: &Device,
            cmd: &Command,
            ctx: &CodecContext,
        ) -> Result<CodecRequest, CodecError> {
            self.good.encode_command(dev, cmd, ctx)
        }
    }

    let mut derived = derive_local("wiz", &[]);
    // Re-probe every tick so consecutive ticks exercise discovery immediately.
    derived.discovery.broadcast = false;
    derived.discovery.every_secs = derived.poll.every_secs;

    let broken_js = r#"
function identify(reply) {
    while (true) {}
}
function decodeState(dev, reply) {
    while (true) {}
}
function encodeCommand(dev, cmd) {
    return null;
}
"#;
    let broken = PsychoScriptCodec::compile(broken_js, &derived).unwrap();
    let fail = Arc::new(AtomicBool::new(true));
    let codec = Arc::new(SwitchableCodec {
        fail: Arc::clone(&fail),
        broken,
        good: WizCodec::default(),
    });

    let bulb = FakeWiz::new("a8bb50000001", "ESP01_SHRGB_03");
    let config_reply = bulb.config();
    let script = Script::new(move |_| Ok(Reply::Datagram(config_reply.clone())));

    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        codec,
        script,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Loop", "192.168.1.10")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();

    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    // First timeout: below consecutive failure threshold.
    ticks.tick().await;
    // Second consecutive timeout: must publish degraded health naming the plugin and plain cause.
    harness.drain_events();
    ticks.tick().await;

    let degraded = harness
        .next_fact_matching("/wiz/connection", SchemaName::adapter_health(), WAIT)
        .await
        .expect("expected degraded adapter.health@1 after consecutive timeouts");
    assert_eq!(degraded.payload["status"], json!("degraded"));
    let reason = degraded.payload["reason"]
        .as_str()
        .expect("degraded health should carry a plain reason");
    assert!(
        reason.contains("WiZ"),
        "degraded health reason should name the plugin, got: {reason:?}"
    );
    assert!(
        !reason.to_ascii_lowercase().contains("codec"),
        "degraded health reason must not use internal jargon 'codec', got: {reason:?}"
    );

    // Recovery: codec succeeds on the next tick and clears degraded health back to running.
    fail.store(false, Ordering::SeqCst);
    harness.drain_events();
    ticks.tick().await;

    let recovered = harness
        .next_fact_matching("/wiz/connection", SchemaName::adapter_health(), WAIT)
        .await
        .expect("expected running adapter.health@1 after codec recovers");
    assert_eq!(recovered.payload["status"], json!("running"));
    assert!(
        recovered.payload.get("reason").is_none(),
        "recovered health should clear reason, got: {:?}",
        recovered.payload
    );
}

#[tokio::test]
async fn script_discovery_filters_the_source_and_service_and_deduplicates_state() {
    use wrath_adapter_vault::{EgressBroker, VaultStore};
    use wrath_core::{BusAction, PrincipalKind, Schema, SchemaPattern, SubscriberClass};
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let source = r#"
        const spec={
            id:"sensor",name:"Sensor",category:"sensors",summary:"Listens to sightings",
            capabilities:{lanHttp:{port:8080}}, discovery:{mdns:["_sample._tcp"]},
            profiles:{plug:["switch"]}
        };
        async function run(ctx) {
            await ctx.bus.mount({id:"one",profile:"plug"});
            await ctx.bus.emit("one","switch",{on:false});
            await ctx.bus.emit("one","switch",{on:false});
            const found=await ctx.discovery.nextEvent();
            if (found.schema!=="discovery.found@1" || found.payload.fingerprint!=="right") throw Error("wrong sighting");
            const lost=await ctx.discovery.nextEvent();
            if (lost.schema!=="discovery.lost@1") throw Error("wrong loss");
            await ctx.bus.emit("one","switch",{on:true});
        }
    "#;
    let harness = hub::hub();
    let principal = "/adapters/discovery";
    let discovery = harness
        .register_principal(principal, PrincipalKind::Adapter, SubscriberClass::Standard)
        .unwrap();
    let found = hub::schema("discovery.found@1");
    let lost = hub::schema("discovery.lost@1");
    for schema in [&found, &lost] {
        harness
            .register_schema(Schema::new(schema.clone(), json!({"type":"object"})))
            .unwrap();
    }
    harness
        .register_thing(principal, vec![found.clone(), lost.clone()], vec![])
        .unwrap();
    harness
        .allow(&discovery, BusAction::Emit, principal, SchemaPattern::Any)
        .unwrap();
    let script = ScriptPackage::compile(source, None).unwrap();
    let adapter = ScriptAdapter::new(
        script,
        Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory()))),
        Arc::new(MemoryKv::new()),
        json!({}),
    );
    let handle = harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    let state = || harness.next_fact_matching("/sensor/one", hub::schema("switch@1"), WAIT);
    assert_eq!(state().await.unwrap().payload, json!({"on":false}));
    let payload = json!({"fingerprint":"right","service_type":"_sample._tcp","transport":"mdns"});
    harness
        .emit(
            principal,
            found.clone(),
            json!({"fingerprint":"fake","service_type":"_sample._tcp","transport":"mdns"}),
        )
        .unwrap();
    harness
        .emit_as(
            &discovery,
            principal,
            found.clone(),
            json!({"fingerprint":"wrong","service_type":"_another._tcp","transport":"mdns"}),
        )
        .unwrap();
    harness
        .emit_as(&discovery, principal, found, payload.clone())
        .unwrap();
    harness
        .emit_as(&discovery, principal, lost, payload)
        .unwrap();
    assert_eq!(
        state().await.ok().map(|event| event.payload),
        Some(json!({"on":true})),
        "{:?}",
        harness.supervisor().status(&handle.principal)
    );
}
