//! End-to-end proof of the concurrency, causality, time-trust and least-privilege guarantees.
//!
//! Every test here corresponds to a defect found by the crate's security review and fixed in
//! `src/`: lost updates under concurrent Requests, a per-Request (rather than adapter-wide)
//! fan-out bound, fan-out that re-entered this adapter through nested groups, derived Facts
//! that dropped the triggering event's causality, and timers/meters that trusted an arbitrary
//! `clock.tick@1` timestamp.

mod common;

use std::sync::Arc;
use std::time::Duration;

use chrono::Duration as ChronoDuration;
use serde_json::{json, Value};
use totem_adapter_helpers::config::{HelpersConfig, MAX_FANOUT_CONCURRENCY};
use totem_adapter_helpers::counter::CounterConfig;
use totem_adapter_helpers::groups::{GroupConfig, GroupKind, GroupMember};
use totem_adapter_helpers::input_select::InputSelectConfig;
use totem_adapter_helpers::schemas;
use totem_adapter_helpers::timer::TimerConfig;
use totem_adapter_helpers::utility_meter::{MeterSource, UtilityMeterConfig};
use totem_adapter_sdk::schemas::{adapter_error, brightness, switch, AdapterErrorPayload};
use totem_adapter_sdk::{AdapterApp, HandlerResponse, SdkResult, TestHarness};
use totem_core::{Adapter, BusAction, EventKind, GrantTarget, SchemaPattern};

/// How long a "nothing must arrive" assertion waits.
const QUIET: Duration = Duration::from_millis(300);

const LAMP_A: &str = "/home/outside/lamp_a";
const LAMP_B: &str = "/home/outside/lamp_b";

/// Builds a member device that answers every `switch@1` Request with a correlated
/// `adapter.error@1` instead of succeeding.
fn erroring_device(name: &str, prefix: &str, thing: &str) -> SdkResult<Arc<AdapterApp>> {
    let builder = AdapterApp::builder(name, prefix)?
        .egress_none()
        .mount_thing(
            thing,
            vec![switch(), adapter_error()],
            vec![switch(), adapter_error()],
        )?
        .on_request_json(
            format!("{prefix}/**"),
            SchemaPattern::Exact(switch()),
            |_req| async move {
                HandlerResponse::typed(&AdapterErrorPayload::new("member_busy", "member is busy"))
            },
        )?;
    Ok(Arc::new(builder.build()?))
}

/// Asserts that `event` is a correlated `Response`, not a bus `Rejection`.
fn assert_response(event: &totem_core::Event, what: &str) {
    assert!(
        matches!(event.kind, EventKind::Response { .. }),
        "{what}: expected a correlated Response, got {:?}",
        event.kind
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_counter_increments_never_lose_an_update() {
    const PATH: &str = "/helpers/presses";
    const REQUESTS: usize = 40;

    let harness = Arc::new(TestHarness::new());
    let app = common::helpers_app(
        HelpersConfig::new("/helpers").with_counter(CounterConfig::new(PATH, "Presses")),
    )
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");

    let mut tasks = Vec::with_capacity(REQUESTS);
    for _ in 0..REQUESTS {
        let harness = Arc::clone(&harness);
        tasks.push(tokio::spawn(async move {
            harness
                .request(
                    PATH,
                    schemas::helper_counter_request(),
                    json!({ "action": "increment" }),
                )
                .await
        }));
    }

    for task in tasks {
        let event = task.await.expect("task joins").expect("request resolves");
        assert_response(&event, "concurrent increment");
    }

    let retained = common::retained_payload(&harness, PATH, &schemas::helper_counter())
        .expect("the counter publishes a retained state");
    assert_eq!(
        retained["value"],
        json!(REQUESTS as i64),
        "every increment must be applied exactly once: {retained}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_toggles_of_a_switch_each_flip_it_exactly_once() {
    const PATH: &str = "/helpers/porch_light";
    // Odd, and below the bus's cap on one sender's pending Requests (64).
    const REQUESTS: usize = 61;

    let harness = Arc::new(TestHarness::new());
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_input_boolean(
        totem_adapter_helpers::input_boolean::InputBooleanConfig::new(PATH, "Porch light", false),
    ))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");

    let mut tasks = Vec::with_capacity(REQUESTS);
    for _ in 0..REQUESTS {
        let harness = Arc::clone(&harness);
        tasks.push(tokio::spawn(async move {
            harness
                .request(PATH, schemas::switch_toggle_request(), json!({}))
                .await
        }));
    }
    let mut answered_on = 0usize;
    for task in tasks {
        let event = task.await.expect("task joins").expect("request resolves");
        assert_response(&event, "concurrent toggle");
        if event.payload["on"] == json!(true) {
            answered_on += 1;
        }
    }

    // From off, one flip at a time: the answers alternate on, off, on, ... and the switch
    // ends on after an odd number of toggles.
    assert_eq!(answered_on, REQUESTS.div_ceil(2), "each toggle answers the state it left");
    for schema in [switch(), schemas::helper_boolean()] {
        let retained = common::retained_payload(&harness, PATH, &schema).expect("retained state");
        assert_eq!(retained, json!({ "on": true }), "{schema} after {REQUESTS} toggles");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_select_steps_all_land() {
    const PATH: &str = "/helpers/house_mode";
    const REQUESTS: usize = 12;

    let harness = Arc::new(TestHarness::new());
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_input_select(
        InputSelectConfig::new(
            PATH,
            "House Mode",
            vec!["Home".to_owned(), "Away".to_owned(), "Night".to_owned()],
        ),
    ))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");

    let mut tasks = Vec::with_capacity(REQUESTS);
    for _ in 0..REQUESTS {
        let harness = Arc::clone(&harness);
        tasks.push(tokio::spawn(async move {
            harness
                .request(
                    PATH,
                    schemas::helper_select_request(),
                    json!({ "action": "next" }),
                )
                .await
        }));
    }
    for task in tasks {
        let event = task.await.expect("task joins").expect("request resolves");
        assert_response(&event, "concurrent next");
    }

    let retained = common::retained_payload(&harness, PATH, &schemas::helper_select())
        .expect("the select publishes a retained state");
    assert_eq!(
        retained["option"],
        json!("Home"),
        "{REQUESTS} steps around a 3-option allowlist must land back on the first option: {retained}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_fan_out_never_exceeds_the_concurrency_bound() {
    const GROUP: &str = "/helpers/all_lights";
    const MEMBERS: usize = 24;

    let member_paths: Vec<String> = (0..MEMBERS)
        .map(|i| format!("/home/outside/lamp_{i:02}"))
        .collect();
    let member_refs: Vec<&str> = member_paths.iter().map(String::as_str).collect();

    let harness = TestHarness::new();
    let (stub, mut stub_state, _principal) = common::stub_device_with_delay(
        "stub-devices",
        "/home/outside",
        &member_refs,
        Duration::from_millis(40),
    )
    .expect("stub builds");
    let app = common::helpers_app(
        HelpersConfig::new("/helpers").with_group(GroupConfig::new(
            GROUP,
            "All Outside Lights",
            GroupKind::Light,
            member_refs
                .iter()
                .map(|path| GroupMember::light(*path))
                .collect(),
        )),
    )
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");
    harness.mount_app(stub).await.expect("stub mounts");

    let response = harness
        .request(GROUP, switch(), json!({ "on": true }))
        .await
        .expect("request resolves");
    assert_response(&response, "group fan-out");

    assert_eq!(
        response.payload["delivered"],
        json!(MEMBERS),
        "{}",
        response.payload
    );
    assert_eq!(response.payload["failed"], json!(0), "{}", response.payload);
    for path in &member_paths {
        assert_eq!(
            stub_state.count_for(path),
            1,
            "{path} must be commanded exactly once"
        );
    }
    assert!(
        stub_state.peak_concurrency() <= MAX_FANOUT_CONCURRENCY,
        "fan-out ran {} member Requests at once, above the bound of {MAX_FANOUT_CONCURRENCY}",
        stub_state.peak_concurrency()
    );
}

#[tokio::test]
async fn forwarded_member_requests_preserve_the_callers_causality() {
    const GROUP: &str = "/helpers/all_lights";

    let harness = TestHarness::new();
    let (stub, mut stub_state, _principal) =
        common::stub_device("stub-devices", "/home/outside", &[LAMP_A]).expect("stub builds");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(GroupConfig::new(
        GROUP,
        "All Outside Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A)],
    )))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");
    harness.mount_app(stub).await.expect("stub mounts");

    let response = harness
        .request(GROUP, switch(), json!({ "on": true }))
        .await
        .expect("request resolves");
    assert_response(&response, "group fan-out");

    let recorded = stub_state.recorded();
    assert_eq!(recorded.len(), 1, "the member is commanded once");
    let member_request = &recorded[0];

    // The Response is caused by the group Request, so its `caused_by` IS the group Request id.
    let group_request_id = response
        .causality
        .caused_by
        .expect("a Response is causally linked to its Request")
        .to_string();
    assert_eq!(
        member_request.caused_by.as_deref(),
        Some(group_request_id.as_str()),
        "the forwarded Request must be caused by the group Request"
    );
    assert_eq!(
        member_request.trace_id,
        response.causality.trace_id.to_string(),
        "the forwarded Request must stay in the caller's trace"
    );
    assert!(
        member_request.hop_count <= response.causality.hop_count,
        "the forwarded Request must not regain hop budget ({} vs {})",
        member_request.hop_count,
        response.causality.hop_count
    );
}

#[tokio::test]
async fn a_nested_group_fans_out_to_leaf_members_only() {
    const OUTER: &str = "/helpers/all_outdoor_lights";
    const INNER: &str = "/helpers/porch_lights";

    let harness = TestHarness::new();
    let (stub, mut stub_state, _principal) =
        common::stub_device("stub-devices", "/home/outside", &[LAMP_A]).expect("stub builds");
    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_group(GroupConfig::new(
                INNER,
                "Porch Lights",
                GroupKind::Light,
                vec![GroupMember::light(LAMP_A)],
            ))
            .with_group(GroupConfig::new(
                OUTER,
                "All Outdoor Lights",
                GroupKind::Light,
                vec![GroupMember::light_group(INNER)],
            )),
    )
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");
    harness.mount_app(stub).await.expect("stub mounts");

    let response = harness
        .request(OUTER, switch(), json!({ "on": true }))
        .await
        .expect("request resolves");
    assert_response(&response, "nested group fan-out");

    // Flattening means the outer group commands the leaf directly and never re-enters this
    // adapter's own Request handlers through the inner group.
    assert_eq!(
        response.payload["member_count"],
        json!(1),
        "{}",
        response.payload
    );
    assert_eq!(
        response.payload["delivered"],
        json!(1),
        "{}",
        response.payload
    );
    assert_eq!(
        stub_state.count_for(LAMP_A),
        1,
        "the leaf member is commanded exactly once"
    );
    assert_eq!(
        stub_state.count_for(INNER),
        0,
        "a group path must never receive a forwarded Request"
    );
}

#[tokio::test]
async fn a_member_that_answers_with_an_error_is_reported_as_failed() {
    const GROUP: &str = "/helpers/all_lights";

    let harness = TestHarness::new();
    let erroring = erroring_device("erroring-device", "/home/outside", LAMP_A)
        .expect("erroring device builds");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(GroupConfig::new(
        GROUP,
        "All Outside Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A)],
    )))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");
    harness.mount_app(erroring).await.expect("device mounts");

    let response = harness
        .request(GROUP, switch(), json!({ "on": true }))
        .await
        .expect("request resolves");
    assert_response(&response, "fan-out to an erroring member");

    assert_eq!(response.payload["ok"], json!(false), "{}", response.payload);
    assert_eq!(response.payload["failed"], json!(1), "{}", response.payload);
    let results = response.payload["results"]
        .as_array()
        .expect("results is an array");
    assert_eq!(results.len(), 1, "{}", response.payload);
    assert_eq!(results[0]["ok"], json!(false), "{}", results[0]);
    let error = results[0]["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("member_busy"),
        "the member's own error must be surfaced, got {error:?}"
    );
}

#[tokio::test]
async fn a_group_only_holds_grants_for_its_configured_members() {
    const GROUP: &str = "/helpers/all_lights";

    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(GroupConfig::new(
        GROUP,
        "All Outside Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A), GroupMember::light(LAMP_B)],
    )))
    .expect("adapter builds");

    let manifest = app.manifest();
    let mut request_targets = Vec::new();
    for grant in &manifest.bus_grants {
        if grant.action != BusAction::Request {
            continue;
        }
        match &grant.target {
            GrantTarget::PathGlob(glob) => request_targets.push(glob.as_str().to_owned()),
            GrantTarget::ExactPath(path) => request_targets.push(path.as_str().to_owned()),
            GrantTarget::Thing(_) => panic!("fan-out grants must not be Thing-pinned"),
        }
        assert!(
            !matches!(grant.target, GrantTarget::PathGlob(ref g) if g.as_str() == "/**"),
            "a group must never hold a wildcard Request grant"
        );
    }

    assert!(
        !request_targets.is_empty(),
        "the group must hold Request grants"
    );
    for target in &request_targets {
        assert!(
            target == LAMP_A || target == LAMP_B,
            "Request grant on an unconfigured path: {target}"
        );
    }
}

#[tokio::test]
async fn an_implausible_future_tick_neither_fires_nor_wedges_a_timer() {
    const PATH: &str = "/helpers/laundry";

    let harness = TestHarness::new();
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_timer(TimerConfig::new(
        PATH,
        "Laundry Timer",
        60.0,
    )))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");

    let started = harness
        .request(
            PATH,
            schemas::helper_timer_request(),
            json!({ "action": "start" }),
        )
        .await
        .expect("start resolves");
    assert_response(&started, "start");
    harness.drain_events();

    // Ten years ahead: far outside the tolerated clock skew.
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        started.timestamp + ChronoDuration::days(3650),
        1,
    )
    .expect("tick emits");

    common::assert_no_fact(&harness, PATH, schemas::timer_finished(), QUIET).await;
    let retained = common::retained_payload(&harness, PATH, &schemas::helper_timer())
        .expect("the timer publishes a retained state");
    assert_eq!(
        retained["state"],
        json!("active"),
        "an implausible tick must not fire or move the timer: {retained}"
    );

    // The timer must still work afterwards: the wedge is gone.
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        started.timestamp + ChronoDuration::seconds(120),
        2,
    )
    .expect("tick emits");
    let finished = common::expect_fact(&harness, PATH, schemas::timer_finished()).await;
    assert_eq!(finished["duration_secs"], json!(60.0), "{finished}");
}

#[tokio::test]
async fn an_implausible_future_tick_cannot_move_a_meter_cycle() {
    const METER: &str = "/helpers/grid_daily";
    const SOURCE: &str = "/home/energy/grid";

    let harness = TestHarness::new();
    harness
        .register_thing(SOURCE, vec![schemas::energy_kwh()], Vec::new())
        .expect("source registers");
    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            // Time travel is a test-only affordance: eight days lets the +2 day rollover tick
            // through while the +3650 day tick is still refused. The production default is 300 s.
            .with_max_clock_skew_secs(8 * 24 * 60 * 60)
            .with_utility_meter(UtilityMeterConfig::new(
                METER,
                "Grid Daily",
                SOURCE,
                MeterSource::EnergyKwh,
                schemas::MeterCycle::Daily,
            )),
    )
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");

    harness
        .emit(SOURCE, schemas::energy_kwh(), json!({ "kwh": 100.0 }))
        .expect("baseline emits");
    harness
        .emit(SOURCE, schemas::energy_kwh(), json!({ "kwh": 105.0 }))
        .expect("reading emits");
    let reading = common::expect_event_where(&harness, METER, schemas::utility_meter(), |p| {
        p["total"] == json!(5.0)
    })
    .await;
    let before = common::retained_payload(&harness, METER, &schemas::utility_meter())
        .expect("the meter publishes a retained state");
    assert_eq!(before["total"], json!(5.0), "{before}");
    harness.drain_events();

    common::emit_tick_at(
        &harness,
        "/clock/tick",
        reading.timestamp + ChronoDuration::days(3650),
        1,
    )
    .expect("tick emits");

    common::assert_no_fact(&harness, METER, schemas::utility_meter(), QUIET).await;
    let after = common::retained_payload(&harness, METER, &schemas::utility_meter())
        .expect("the meter still publishes a retained state");
    assert_eq!(
        after, before,
        "an implausible tick must leave the meter cycle untouched"
    );

    // A plausible tick still rolls the cycle over.
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        reading.timestamp + ChronoDuration::days(2),
        2,
    )
    .expect("tick emits");
    let rolled = common::expect_fact_where(&harness, METER, schemas::utility_meter(), |p| {
        p["total"] == json!(0.0)
    })
    .await;
    assert_eq!(
        rolled["last_source_value"],
        json!(105.0),
        "rollover must keep the source baseline: {rolled}"
    );
}

#[tokio::test]
async fn a_small_meter_regression_does_not_inject_the_whole_reading() {
    const METER: &str = "/helpers/grid_daily";
    const SOURCE: &str = "/home/energy/grid";

    let harness = TestHarness::new();
    harness
        .register_thing(SOURCE, vec![schemas::energy_kwh()], Vec::new())
        .expect("source registers");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_utility_meter(
        UtilityMeterConfig::new(
            METER,
            "Grid Daily",
            SOURCE,
            MeterSource::EnergyKwh,
            schemas::MeterCycle::Daily,
        ),
    ))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");

    harness
        .emit(SOURCE, schemas::energy_kwh(), json!({ "kwh": 1500.0 }))
        .expect("baseline emits");
    harness
        .emit(SOURCE, schemas::energy_kwh(), json!({ "kwh": 1510.0 }))
        .expect("reading emits");
    common::expect_fact_where(&harness, METER, schemas::utility_meter(), |p| {
        p["total"] == json!(10.0)
    })
    .await;
    let before = common::retained_payload(&harness, METER, &schemas::utility_meter())
        .expect("the meter publishes a retained state");
    assert_eq!(before["total"], json!(10.0), "{before}");
    harness.drain_events();

    // A source re-publishes a slightly older value: rounding, or a corrected reading.
    harness
        .emit(SOURCE, schemas::energy_kwh(), json!({ "kwh": 1509.99 }))
        .expect("regression emits");

    common::assert_no_fact(&harness, METER, schemas::utility_meter(), QUIET).await;
    let after = common::retained_payload(&harness, METER, &schemas::utility_meter())
        .expect("the meter still publishes a retained state");
    assert_eq!(
        after["total"],
        json!(10.0),
        "a small regression adds nothing: {after}"
    );
    assert_eq!(
        after["resets"],
        json!(0),
        "a small regression is not a reset: {after}"
    );
}

#[tokio::test]
async fn a_group_fact_is_causally_derived_from_the_member_fact() {
    const GROUP: &str = "/helpers/all_lights";

    let harness = TestHarness::new();
    let (stub, _state, principal) =
        common::stub_device("stub-devices", "/home/outside", &[LAMP_A]).expect("stub builds");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(GroupConfig::new(
        GROUP,
        "All Outside Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A)],
    )))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");
    harness.mount_app(stub).await.expect("stub mounts");

    let member_fact = harness
        .emit_as(&principal, LAMP_A, switch(), json!({ "on": true }))
        .expect("member fact emits");

    // Skip the initial all-unknown Fact published at startup; we want the reacting one.
    let group_fact = common::expect_event_where(&harness, GROUP, schemas::group_light(), |p| {
        p["any_on"] == json!(true)
    })
    .await;
    assert_eq!(
        group_fact.causality.caused_by,
        Some(member_fact),
        "a derived group Fact must be caused by the member Fact that triggered it"
    );
    assert_eq!(
        group_fact.payload["any_on"],
        json!(true),
        "{}",
        group_fact.payload
    );
}

#[tokio::test]
async fn a_brightness_fan_out_skips_members_without_a_level() {
    const GROUP: &str = "/helpers/all_lights";

    let harness = TestHarness::new();
    let (stub, mut stub_state, _principal) =
        common::stub_device("stub-devices", "/home/outside", &[LAMP_A, LAMP_B])
            .expect("stub builds");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(GroupConfig::new(
        GROUP,
        "All Outside Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A), GroupMember::switch(LAMP_B)],
    )))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");
    harness.mount_app(stub).await.expect("stub mounts");

    let response = harness
        .request(GROUP, brightness(), json!({ "level": 0.25 }))
        .await
        .expect("request resolves");
    assert_response(&response, "brightness fan-out");

    assert_eq!(
        stub_state.payloads_for(LAMP_A, "brightness@1"),
        vec![json!({ "level": 0.25 })],
        "the member with a level schema is commanded"
    );
    assert_eq!(
        stub_state.count_for(LAMP_B),
        0,
        "a member without a level schema must not be sent a brightness Request"
    );
    assert_eq!(
        response.payload["skipped"],
        json!(1),
        "{}",
        response.payload
    );
}

#[tokio::test]
async fn helpers_start_on_a_bus_that_has_no_sdk_schemas_registered() {
    // The helpers adapter registers every schema it emits or requests, so it must start even
    // when nothing else on the bus has registered switch@1 yet.
    use totem_core::{EventBus, Path, PrincipalId, Supervisor};

    let bus = EventBus::new("bare-bus");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let root = PrincipalId::root();
    for action in [
        BusAction::Emit,
        BusAction::Receive,
        BusAction::Request,
        BusAction::Mount,
        BusAction::RegisterSchema,
    ] {
        let _ = bus.grants().add_grant(totem_core::Grant::new(
            root.clone(),
            action,
            GrantTarget::PathGlob(totem_core::PathGlob::any()),
            SchemaPattern::Any,
            totem_core::GrantEffect::Allow,
            root.clone(),
        ));
    }

    let app = common::helpers_app(HelpersConfig::new("/helpers").with_input_boolean(
        totem_adapter_helpers::input_boolean::InputBooleanConfig::new(
            "/helpers/guest_mode",
            "Guest Mode",
            false,
        ),
    ))
    .expect("adapter builds");

    let prev_gen = app.run_generation();
    supervisor
        .start_root_adapter(Arc::clone(&app) as Arc<dyn Adapter>)
        .expect("the adapter starts");
    tokio::time::timeout(Duration::from_secs(5), app.wait_ready_after(prev_gen))
        .await
        .expect("readiness does not hang")
        .expect("the adapter becomes ready on a bare bus");

    let thing_id = bus
        .paths()
        .resolve(&Path::new("/helpers/guest_mode").expect("valid path"))
        .expect("the helper Thing is mounted");
    let retained = bus
        .retained_event(thing_id, &schemas::helper_boolean())
        .expect("the helper published its initial retained state");
    assert_eq!(retained.payload["on"], Value::Bool(false));

    supervisor.shutdown_all();
}

#[tokio::test]
async fn the_default_clock_window_refuses_a_tick_a_week_ahead() {
    const PATH: &str = "/helpers/laundry";

    // The production default must be far shorter than the longest timer and than every meter
    // cycle, otherwise one future-dated tick could fire every timer at once.
    assert_eq!(
        HelpersConfig::new("/helpers").max_clock_skew_secs,
        totem_adapter_helpers::config::DEFAULT_MAX_CLOCK_SKEW_SECS,
        "the default clock window must stay tight"
    );
    assert!(
        totem_adapter_helpers::config::DEFAULT_MAX_CLOCK_SKEW_SECS
            < totem_adapter_helpers::config::MAX_TIMER_DURATION_SECS as i64,
        "the default window must be shorter than the longest timer"
    );

    let harness = TestHarness::new();
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_timer(TimerConfig::new(
        PATH,
        "Laundry Timer",
        60.0,
    )))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");

    let started = harness
        .request(
            PATH,
            schemas::helper_timer_request(),
            json!({ "action": "start" }),
        )
        .await
        .expect("start resolves");
    assert_response(&started, "start");
    harness.drain_events();

    // A week ahead: longer than any timer, and far outside the default window.
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        started.timestamp + ChronoDuration::days(8),
        1,
    )
    .expect("tick emits");

    common::assert_no_fact(&harness, PATH, schemas::timer_finished(), QUIET).await;
    let retained = common::retained_payload(&harness, PATH, &schemas::helper_timer())
        .expect("the timer publishes a retained state");
    assert_eq!(
        retained["state"],
        json!("active"),
        "a tick a week ahead must not fire a 60 second timer: {retained}"
    );

    // A tick inside the default window still works.
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        started.timestamp + ChronoDuration::seconds(120),
        2,
    )
    .expect("tick emits");
    let finished = common::expect_fact(&harness, PATH, schemas::timer_finished()).await;
    assert_eq!(finished["duration_secs"], json!(60.0), "{finished}");
}

#[tokio::test]
async fn a_default_window_meter_ignores_a_tick_a_week_ahead() {
    const METER: &str = "/helpers/grid_daily";
    const SOURCE: &str = "/home/energy/grid";

    let harness = TestHarness::new();
    harness
        .register_thing(SOURCE, vec![schemas::energy_kwh()], Vec::new())
        .expect("source registers");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_utility_meter(
        UtilityMeterConfig::new(
            METER,
            "Grid Daily",
            SOURCE,
            MeterSource::EnergyKwh,
            schemas::MeterCycle::Daily,
        ),
    ))
    .expect("adapter builds");
    common::mount_helpers(&harness, app).await.expect("mounts");

    harness
        .emit(SOURCE, schemas::energy_kwh(), json!({ "kwh": 100.0 }))
        .expect("baseline emits");
    harness
        .emit(SOURCE, schemas::energy_kwh(), json!({ "kwh": 105.0 }))
        .expect("reading emits");
    let reading = common::expect_event_where(&harness, METER, schemas::utility_meter(), |p| {
        p["total"] == json!(5.0)
    })
    .await;
    let before = common::retained_payload(&harness, METER, &schemas::utility_meter())
        .expect("the meter publishes a retained state");
    harness.drain_events();

    // A week ahead, under the DEFAULT window: refused, so no cycle is rolled or pinned.
    common::emit_tick_at(
        &harness,
        "/clock/tick",
        reading.timestamp + ChronoDuration::days(8),
        1,
    )
    .expect("tick emits");

    common::assert_no_fact(&harness, METER, schemas::utility_meter(), QUIET).await;
    let after = common::retained_payload(&harness, METER, &schemas::utility_meter())
        .expect("the meter still publishes a retained state");
    assert_eq!(after, before, "an implausible tick must not move the cycle");

    // A reading still accumulates normally afterwards.
    harness
        .emit(SOURCE, schemas::energy_kwh(), json!({ "kwh": 107.0 }))
        .expect("reading emits");
    let next = common::expect_fact_where(&harness, METER, schemas::utility_meter(), |p| {
        p["total"] == json!(7.0)
    })
    .await;
    assert_eq!(next["resets"], json!(0), "{next}");
}
