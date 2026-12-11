//! End-to-end proof of the virtual groups through a real `totem-core` bus.
//!
//! Every assertion here goes through the bus: retained group Facts, correlated Responses to a
//! group Request, and synthetic bus Rejections. Nothing calls into the adapter's internals.

mod common;

use std::time::Duration;

use serde_json::{json, Value};
use totem_adapter_helpers::config::MAX_FANOUT_CONCURRENCY;
use totem_adapter_helpers::groups::{GroupConfig, GroupKind, GroupMember};
use totem_adapter_helpers::schemas::{group_binary_sensor, group_light, group_switch};
use totem_adapter_helpers::{HelpersConfig, HelpersError};
use totem_adapter_sdk::schemas::{brightness, occupancy, switch};
use totem_adapter_sdk::TestHarness;
use totem_core::{Event, EventKind, PrincipalId, RejectionReason, SchemaName};

/// Path of the virtual light group under test.
const GROUP: &str = "/helpers/all_lights";

/// Two stub-owned member lights.
const LAMP_A: &str = "/home/outside/lamp_a";
const LAMP_B: &str = "/home/outside/lamp_b";

/// A member Thing that resolves on the bus but that no adapter owns.
const ORPHAN: &str = "/home/attic/orphan_lamp";

/// How long a "nothing else happens" assertion waits.
const QUIET: Duration = Duration::from_millis(250);

/// A live rig: the harness plus the stub member owner mounted beside the Helpers adapter.
struct Fixture {
    harness: TestHarness,
    stub: common::StubDeviceState,
    stub_principal: PrincipalId,
}

impl Fixture {
    /// Emits a member Fact as the stub member owner.
    fn member_fact(&self, path: &str, schema: SchemaName, payload: Value) {
        self.harness
            .emit_as(&self.stub_principal, path, schema, payload)
            .expect("member fact emits");
    }
}

/// Boots the Helpers adapter with `group` and a stub member owner for `things`.
///
/// The Helpers adapter is mounted first: it registers the `group.*@1` schemas, and `totem-core`
/// refuses an emit or request for an unregistered schema.
async fn fixture(group: GroupConfig, things: &[&str]) -> Fixture {
    let harness = TestHarness::new();
    let (stub_app, stub_state, stub_principal) =
        common::stub_device("stub-devices", "/home/outside", things).expect("stub device builds");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(group))
        .expect("helpers adapter builds");
    common::mount_helpers(&harness, app)
        .await
        .expect("helpers adapter mounts");
    harness
        .mount_app(stub_app)
        .await
        .expect("stub device mounts");
    Fixture {
        harness,
        stub: stub_state,
        stub_principal,
    }
}

/// The two-light group every aggregation test uses.
fn two_light_group() -> GroupConfig {
    GroupConfig::new(
        GROUP,
        "All Outside Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A), GroupMember::light(LAMP_B)],
    )
}

/// The two-light group every aggregation test boots.
async fn light_group_fixture() -> Fixture {
    fixture(two_light_group(), &[LAMP_A, LAMP_B]).await
}

/// Returns the fan-out result entry recorded for `path`.
fn result_for(summary: &Value, path: &str) -> Value {
    summary["results"]
        .as_array()
        .unwrap_or_else(|| panic!("fan-out summary has no results array: {summary}"))
        .iter()
        .find(|entry| entry["path"] == json!(path))
        .cloned()
        .unwrap_or_else(|| panic!("no fan-out result for {path} in {summary}"))
}

/// Returns every member path appearing in a fan-out summary, in the order reported.
fn result_paths(summary: &Value) -> Vec<String> {
    summary["results"]
        .as_array()
        .unwrap_or_else(|| panic!("fan-out summary has no results array: {summary}"))
        .iter()
        .map(|entry| entry["path"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// Asserts that `event` is a correlated Response and returns its payload.
fn response_payload(event: &Event) -> &Value {
    assert!(
        matches!(event.kind, EventKind::Response { .. }),
        "expected a Response, got {:?} with payload {}",
        event.kind,
        event.payload
    );
    &event.payload
}

// ---------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn group_starts_with_every_member_unknown() {
    let fixture = light_group_fixture().await;

    let payload = common::expect_fact(&fixture.harness, GROUP, group_light()).await;
    assert_eq!(payload["member_count"], json!(2), "{payload}");
    assert_eq!(payload["unknown_count"], json!(2), "{payload}");
    assert_eq!(payload["on_count"], json!(0), "{payload}");
    assert_eq!(payload["any_on"], json!(false), "{payload}");
    assert_eq!(payload["all_on"], json!(false), "{payload}");
    assert!(
        payload.get("brightness").is_none(),
        "no member reported a level yet: {payload}"
    );

    // The initial Fact must be retained so a Flow attaching later sees the current aggregate.
    let retained = common::retained_payload(&fixture.harness, GROUP, &group_light())
        .expect("the initial group fact is retained");
    assert_eq!(retained, payload);
}

#[tokio::test]
async fn light_group_aggregates_member_facts_live() {
    let fixture = light_group_fixture().await;

    fixture.member_fact(LAMP_A, switch(), json!({ "on": true }));
    fixture.member_fact(LAMP_A, brightness(), json!({ "level": 0.4 }));
    fixture.member_fact(LAMP_B, switch(), json!({ "on": true }));
    fixture.member_fact(LAMP_B, brightness(), json!({ "level": 0.8 }));

    let both_on = common::expect_fact_where(&fixture.harness, GROUP, group_light(), |payload| {
        payload["on_count"] == json!(2)
            && payload["unknown_count"] == json!(0)
            && payload
                .get("brightness")
                .and_then(Value::as_f64)
                .is_some_and(|level| (level - 0.6).abs() < 1e-9)
    })
    .await;

    assert_eq!(both_on["any_on"], json!(true), "{both_on}");
    assert_eq!(both_on["all_on"], json!(true), "{both_on}");
    assert_eq!(both_on["member_count"], json!(2), "{both_on}");
    let mean = both_on["brightness"]
        .as_f64()
        .expect("brightness is a number");
    assert!(
        (mean - 0.6).abs() < 1e-9,
        "brightness must be the mean of the reported levels, got {mean}"
    );

    // Turning one member off keeps `any_on` and clears `all_on`.
    fixture.member_fact(LAMP_B, switch(), json!({ "on": false }));

    let one_on = common::expect_fact_where(&fixture.harness, GROUP, group_light(), |payload| {
        payload["on_count"] == json!(1)
            && payload["unknown_count"] == json!(0)
            && payload["all_on"] == json!(false)
    })
    .await;
    assert_eq!(one_on["any_on"], json!(true), "{one_on}");
    assert_eq!(one_on["all_on"], json!(false), "{one_on}");
    assert_eq!(one_on["on_count"], json!(1), "{one_on}");
}

#[tokio::test]
async fn light_group_reports_all_on_false_while_a_member_is_unknown() {
    let fixture = light_group_fixture().await;

    fixture.member_fact(LAMP_A, switch(), json!({ "on": true }));

    let payload = common::expect_fact_where(&fixture.harness, GROUP, group_light(), |payload| {
        payload["unknown_count"] == json!(1)
    })
    .await;
    assert_eq!(payload["any_on"], json!(true), "{payload}");
    assert_eq!(
        payload["all_on"],
        json!(false),
        "an unknown member must never be treated as on: {payload}"
    );
    assert_eq!(payload["unknown_count"], json!(1), "{payload}");
    assert_eq!(payload["on_count"], json!(1), "{payload}");
    assert_eq!(payload["member_count"], json!(2), "{payload}");
}

// ---------------------------------------------------------------------------
// Fan-out
// ---------------------------------------------------------------------------

#[tokio::test]
async fn light_group_fans_a_switch_request_out_to_every_member() {
    let mut fixture = light_group_fixture().await;

    let event = fixture
        .harness
        .request(GROUP, switch(), json!({ "on": true }))
        .await
        .expect("the group request is submitted");
    let summary = response_payload(&event).clone();

    assert_eq!(summary["ok"], json!(true), "{summary}");
    assert_eq!(summary["member_count"], json!(2), "{summary}");
    assert_eq!(summary["delivered"], json!(2), "{summary}");
    assert_eq!(summary["failed"], json!(0), "{summary}");
    assert_eq!(summary["skipped"], json!(0), "{summary}");
    assert_eq!(
        result_paths(&summary),
        vec![LAMP_A.to_owned(), LAMP_B.to_owned()],
        "one result entry per member path, in deterministic order: {summary}"
    );
    for path in [LAMP_A, LAMP_B] {
        assert_eq!(result_for(&summary, path)["ok"], json!(true), "{summary}");
        assert_eq!(fixture.stub.count_for(path), 1, "{path} got one request");
        assert_eq!(
            fixture.stub.payloads_for(path, "switch@1"),
            vec![json!({ "on": true })],
            "{path} received the validated payload"
        );
    }
}

#[tokio::test]
async fn light_group_fans_a_brightness_request_out_to_every_member() {
    let mut fixture = light_group_fixture().await;

    let event = fixture
        .harness
        .request(GROUP, brightness(), json!({ "level": 0.25 }))
        .await
        .expect("the group request is submitted");
    let summary = response_payload(&event).clone();

    assert_eq!(summary["delivered"], json!(2), "{summary}");
    assert_eq!(summary["failed"], json!(0), "{summary}");
    for path in [LAMP_A, LAMP_B] {
        assert_eq!(
            fixture.stub.payloads_for(path, "brightness@1"),
            vec![json!({ "level": 0.25 })],
            "{path} received exactly one brightness request at the requested level"
        );
    }
}

#[tokio::test]
async fn light_group_fan_out_does_not_emit_an_optimistic_state_fact() {
    // One member is owned and answers; the other resolves on the bus but no adapter owns it,
    // so it can never report a state. An optimistic group would claim both are on.
    let harness = TestHarness::new();
    harness
        .register_thing(
            ORPHAN,
            vec![switch(), brightness()],
            vec![switch(), brightness()],
        )
        .expect("the orphan member thing registers");
    let (stub_app, mut stub_state, _stub_principal) =
        common::stub_device("stub-devices", "/home/outside", &[LAMP_A])
            .expect("stub device builds");
    let group = GroupConfig::new(
        GROUP,
        "All Outside Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A), GroupMember::light(ORPHAN)],
    );
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(group))
        .expect("helpers adapter builds");
    common::mount_helpers(&harness, app)
        .await
        .expect("helpers adapter mounts");
    harness
        .mount_app(stub_app)
        .await
        .expect("stub device mounts");

    let before = common::retained_payload(&harness, GROUP, &group_light())
        .expect("the group published an initial retained fact");
    assert_eq!(before["any_on"], json!(false), "{before}");
    assert_eq!(before["unknown_count"], json!(2), "{before}");

    let event = harness
        .request(GROUP, switch(), json!({ "on": true }))
        .await
        .expect("the group request is submitted");
    let summary = response_payload(&event).clone();
    assert_eq!(summary["delivered"], json!(1), "{summary}");
    assert_eq!(summary["failed"], json!(1), "{summary}");
    assert_eq!(stub_state.count_for(LAMP_A), 1);

    // The only member that answered drives the aggregate; the unanswered member stays unknown.
    let after = common::expect_fact_where(&harness, GROUP, group_light(), |payload| {
        payload["on_count"] == json!(1) && payload["unknown_count"] == json!(1)
    })
    .await;
    assert_eq!(after["any_on"], json!(true), "{after}");
    assert_eq!(after["all_on"], json!(false), "{after}");
    assert_eq!(after["member_count"], json!(2), "{after}");

    // And nothing later ever claims the member that never answered is on.
    common::assert_no_fact(&harness, GROUP, group_light(), QUIET).await;
}

#[tokio::test]
async fn fan_out_reports_per_member_failure_without_failing_the_whole_request() {
    let harness = TestHarness::new();
    harness
        .register_thing(
            ORPHAN,
            vec![switch(), brightness()],
            vec![switch(), brightness()],
        )
        .expect("the orphan member thing registers");
    let (stub_app, mut stub_state, _stub_principal) =
        common::stub_device("stub-devices", "/home/outside", &[LAMP_A])
            .expect("stub device builds");
    let group = GroupConfig::new(
        GROUP,
        "All Outside Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A), GroupMember::light(ORPHAN)],
    );
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(group))
        .expect("helpers adapter builds");
    common::mount_helpers(&harness, app)
        .await
        .expect("helpers adapter mounts");
    harness
        .mount_app(stub_app)
        .await
        .expect("stub device mounts");

    let event = harness
        .request(GROUP, switch(), json!({ "on": true }))
        .await
        .expect("the group request is submitted");
    let summary = response_payload(&event).clone();

    assert_eq!(summary["ok"], json!(false), "{summary}");
    let failed = summary["failed"].as_u64().expect("failed is a number");
    assert!(
        failed >= 1,
        "the unowned member must be reported: {summary}"
    );
    assert_eq!(summary["delivered"], json!(1), "{summary}");
    assert_eq!(summary["member_count"], json!(2), "{summary}");

    let failure = result_for(&summary, ORPHAN);
    assert_eq!(failure["ok"], json!(false), "{failure}");
    let error = failure["error"]
        .as_str()
        .expect("a failure carries an error");
    assert!(!error.is_empty(), "the failure reason must not be empty");

    // The healthy member was still commanded: one member's failure never aborts the fan-out.
    assert_eq!(stub_state.count_for(LAMP_A), 1);
    assert_eq!(
        stub_state.payloads_for(LAMP_A, "switch@1"),
        vec![json!({ "on": true })]
    );
}

#[tokio::test]
async fn group_fan_out_is_bounded_but_drops_no_member() {
    // More members than the fan-out concurrency cap: the semaphore must queue, never drop.
    let member_count = MAX_FANOUT_CONCURRENCY + 4;
    let paths: Vec<String> = (1..=member_count)
        .map(|index| format!("/home/outside/lamp_{index:02}"))
        .collect();
    let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let members = path_refs
        .iter()
        .map(|path| GroupMember::light(*path))
        .collect::<Vec<_>>();
    let group = GroupConfig::new(GROUP, "All Outside Lights", GroupKind::Light, members);

    let mut fixture = fixture(group, &path_refs).await;

    let event = fixture
        .harness
        .request(GROUP, switch(), json!({ "on": true }))
        .await
        .expect("the group request is submitted");
    let summary = response_payload(&event).clone();

    assert_eq!(summary["member_count"], json!(member_count), "{summary}");
    assert_eq!(summary["delivered"], json!(member_count), "{summary}");
    assert_eq!(summary["failed"], json!(0), "{summary}");
    assert_eq!(summary["ok"], json!(true), "{summary}");
    for path in &path_refs {
        assert_eq!(
            fixture.stub.count_for(path),
            1,
            "{path} must receive exactly one request"
        );
    }
}

// ---------------------------------------------------------------------------
// Kinds
// ---------------------------------------------------------------------------

#[tokio::test]
async fn switch_group_aggregates_and_fans_out() {
    const SWITCH_GROUP: &str = "/helpers/outside_switches";
    let group = GroupConfig::new(
        SWITCH_GROUP,
        "Outside Switches",
        GroupKind::Switch,
        vec![GroupMember::switch(LAMP_A), GroupMember::switch(LAMP_B)],
    );
    let mut fixture = fixture(group, &[LAMP_A, LAMP_B]).await;

    let initial = common::expect_fact(&fixture.harness, SWITCH_GROUP, group_switch()).await;
    assert_eq!(initial["member_count"], json!(2), "{initial}");
    assert_eq!(initial["unknown_count"], json!(2), "{initial}");
    assert!(
        initial.get("brightness").is_none(),
        "a switch group reports no level: {initial}"
    );

    fixture.member_fact(LAMP_A, switch(), json!({ "on": true }));
    let partial =
        common::expect_fact_where(&fixture.harness, SWITCH_GROUP, group_switch(), |payload| {
            payload["on_count"] == json!(1)
        })
        .await;
    assert_eq!(partial["any_on"], json!(true), "{partial}");
    assert_eq!(partial["all_on"], json!(false), "{partial}");

    fixture.member_fact(LAMP_B, switch(), json!({ "on": true }));
    let all_on =
        common::expect_fact_where(&fixture.harness, SWITCH_GROUP, group_switch(), |payload| {
            payload["on_count"] == json!(2)
        })
        .await;
    assert_eq!(all_on["all_on"], json!(true), "{all_on}");
    assert_eq!(all_on["unknown_count"], json!(0), "{all_on}");

    let event = fixture
        .harness
        .request(SWITCH_GROUP, switch(), json!({ "on": false }))
        .await
        .expect("the group request is submitted");
    let summary = response_payload(&event).clone();
    assert_eq!(summary["delivered"], json!(2), "{summary}");
    for path in [LAMP_A, LAMP_B] {
        assert_eq!(
            fixture.stub.payloads_for(path, "switch@1"),
            vec![json!({ "on": false })],
            "{path} received the fanned-out switch request"
        );
    }
}

/// A group that can be switched says whether it is on the way a switch does, so it can be
/// toggled, be a routine's trigger or condition, and be kept in a scene. Until a member has
/// reported, it says nothing rather than "off".
#[tokio::test]
async fn a_switchable_group_reports_whether_it_is_on_like_a_switch() {
    const SWITCH_GROUP: &str = "/helpers/outside_switches";
    let group = GroupConfig::new(
        SWITCH_GROUP,
        "Outside Switches",
        GroupKind::Switch,
        vec![GroupMember::switch(LAMP_A), GroupMember::switch(LAMP_B)],
    );
    let fixture = fixture(group, &[LAMP_A, LAMP_B]).await;
    common::expect_fact(&fixture.harness, SWITCH_GROUP, group_switch()).await;
    assert_eq!(
        common::retained_payload(&fixture.harness, SWITCH_GROUP, &switch()),
        None,
        "a group whose members have not reported is not off"
    );

    fixture.member_fact(LAMP_A, switch(), json!({ "on": true }));
    let on = common::expect_fact_where(&fixture.harness, SWITCH_GROUP, switch(), |payload| {
        payload["on"] == json!(true)
    })
    .await;
    assert_eq!(on, json!({ "on": true }));

    fixture.member_fact(LAMP_A, switch(), json!({ "on": false }));
    fixture.member_fact(LAMP_B, switch(), json!({ "on": false }));
    common::expect_fact_where(&fixture.harness, SWITCH_GROUP, switch(), |payload| {
        payload["on"] == json!(false)
    })
    .await;

    let lights = light_group_fixture().await;
    lights.member_fact(LAMP_B, switch(), json!({ "on": true }));
    common::expect_fact_where(&lights.harness, GROUP, switch(), |payload| payload["on"] == json!(true)).await;
}

#[tokio::test]
async fn binary_sensor_group_is_read_only() {
    const SENSOR_GROUP: &str = "/helpers/downstairs_motion";
    const MOTION_A: &str = "/home/downstairs/motion";
    const MOTION_B: &str = "/home/downstairs/hall_motion";

    let harness = TestHarness::new();
    for path in [MOTION_A, MOTION_B] {
        harness
            .register_thing(path, vec![occupancy()], Vec::new())
            .expect("the occupancy member registers");
    }
    let group = GroupConfig::new(
        SENSOR_GROUP,
        "Downstairs Motion",
        GroupKind::BinarySensor,
        vec![
            GroupMember::occupancy(MOTION_A),
            GroupMember::occupancy(MOTION_B),
        ],
    );
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(group))
        .expect("helpers adapter builds");
    common::mount_helpers(&harness, app)
        .await
        .expect("helpers adapter mounts");

    let initial = common::expect_fact(&harness, SENSOR_GROUP, group_binary_sensor()).await;
    assert_eq!(initial["unknown_count"], json!(2), "{initial}");

    harness
        .emit(MOTION_A, occupancy(), json!({ "occupied": true }))
        .expect("the occupancy fact emits");
    let one = common::expect_fact_where(&harness, SENSOR_GROUP, group_binary_sensor(), |payload| {
        payload["on_count"] == json!(1)
    })
    .await;
    assert_eq!(one["any_on"], json!(true), "{one}");
    assert_eq!(one["all_on"], json!(false), "{one}");
    assert_eq!(one["unknown_count"], json!(1), "{one}");

    // A binary-sensor group accepts no commands: the bus itself refuses the Request.
    let event = harness
        .request(SENSOR_GROUP, switch(), json!({ "on": true }))
        .await
        .expect("the request is submitted");
    match event.kind {
        EventKind::Rejection {
            reason: RejectionReason::NoRoute,
            ..
        } => {}
        other => panic!("a read-only group must answer NoRoute, got {other:?}"),
    }

    // The rejection changed nothing: the aggregate still reports what the members reported.
    let retained = common::retained_payload(&harness, SENSOR_GROUP, &group_binary_sensor())
        .expect("the group fact is retained");
    assert_eq!(retained, one);
}

// ---------------------------------------------------------------------------
// Composition
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nested_group_composes() {
    const INNER: &str = "/helpers/porch_lights";
    const OUTER: &str = "/helpers/all_outdoor_lights";

    let inner = GroupConfig::new(
        INNER,
        "Porch Lights",
        GroupKind::Light,
        vec![GroupMember::light(LAMP_A)],
    );
    let outer = GroupConfig::new(
        OUTER,
        "All Outdoor Lights",
        GroupKind::Light,
        vec![GroupMember::light_group(INNER)],
    );

    let harness = TestHarness::new();
    let (stub_app, _stub_state, stub_principal) =
        common::stub_device("stub-devices", "/home/outside", &[LAMP_A])
            .expect("stub device builds");
    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_group(inner)
            .with_group(outer),
    )
    .expect("helpers adapter builds");
    common::mount_helpers(&harness, app)
        .await
        .expect("helpers adapter mounts");
    harness
        .mount_app(stub_app)
        .await
        .expect("stub device mounts");

    harness
        .emit_as(&stub_principal, LAMP_A, switch(), json!({ "on": true }))
        .expect("the member fact emits");
    harness
        .emit_as(
            &stub_principal,
            LAMP_A,
            brightness(),
            json!({ "level": 0.5 }),
        )
        .expect("the member fact emits");

    let inner_state = common::expect_fact_where(&harness, INNER, group_light(), |payload| {
        payload["any_on"] == json!(true)
    })
    .await;
    assert_eq!(inner_state["on_count"], json!(1), "{inner_state}");

    let outer_state = common::expect_fact_where(&harness, OUTER, group_light(), |payload| {
        payload["any_on"] == json!(true)
    })
    .await;
    assert_eq!(outer_state["member_count"], json!(1), "{outer_state}");
    assert_eq!(outer_state["on_count"], json!(1), "{outer_state}");
    assert_eq!(outer_state["all_on"], json!(true), "{outer_state}");
    assert_eq!(outer_state["unknown_count"], json!(0), "{outer_state}");
}

// ---------------------------------------------------------------------------
// Cycle rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_group_can_never_include_itself() {
    const LOOP: &str = "/helpers/loop";
    let config = HelpersConfig::new("/helpers").with_group(GroupConfig::new(
        LOOP,
        "Looping Group",
        GroupKind::Light,
        vec![GroupMember::light_group(LOOP)],
    ));

    let validation = config
        .validate()
        .expect_err("a self-including group is invalid");
    assert!(
        matches!(validation, HelpersError::GroupCycle(_)),
        "{validation:?}"
    );

    // At run time the looping group is left out, named, and nothing else stops.
    let (kept, left_out) = config.without_broken_groups();
    assert!(kept.groups.is_empty());
    assert_eq!(left_out.len(), 1, "{left_out:?}");
    assert_eq!(left_out[0].0, LOOP);
    assert!(left_out[0].1.contains("includes itself"), "{left_out:?}");
}

#[tokio::test]
async fn two_groups_that_reach_each_other_are_rejected() {
    let config = HelpersConfig::new("/helpers")
        .with_group(GroupConfig::new(
            "/helpers/group_a",
            "Group A",
            GroupKind::Light,
            vec![GroupMember::light_group("/helpers/group_b")],
        ))
        .with_group(GroupConfig::new(
            "/helpers/group_b",
            "Group B",
            GroupKind::Light,
            vec![GroupMember::light_group("/helpers/group_a")],
        ));

    let validation = config
        .validate()
        .expect_err("a cyclic group graph is invalid");
    assert!(
        matches!(validation, HelpersError::GroupCycle(_)),
        "{validation:?}"
    );

    let (kept, left_out) = config.without_broken_groups();
    assert!(kept.groups.is_empty(), "both groups are in the loop");
    let paths: Vec<&str> = left_out.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, ["/helpers/group_a", "/helpers/group_b"]);
}

/// One bad group never takes the other helpers down with it: the hub leaves it out, says
/// which and why, and every other helper and group still works.
#[tokio::test]
async fn a_looping_group_is_left_out_and_every_other_helper_still_works() {
    const LOOP: &str = "/helpers/loop";
    const GOOD: &str = "/helpers/outside";
    let config = HelpersConfig::new("/helpers")
        .with_group(GroupConfig::new(LOOP, "Looping Group", GroupKind::Switch, vec![GroupMember::switch_group(LOOP)]))
        .with_group(GroupConfig::new(
            GOOD,
            "Outside",
            GroupKind::Switch,
            vec![GroupMember::switch(LAMP_A), GroupMember::switch(LAMP_B)],
        ));
    let harness = TestHarness::new();
    let (stub_app, stub, stub_principal) =
        common::stub_device("stub-devices", "/home/outside", &[LAMP_A, LAMP_B]).expect("stub device builds");
    let app = common::helpers_app(config).expect("a looping group does not stop the helpers");
    common::mount_helpers(&harness, app).await.expect("helpers mount");
    harness.mount_app(stub_app).await.expect("stub mounts");
    let fixture = Fixture { harness, stub, stub_principal };

    fixture.member_fact(LAMP_A, switch(), json!({ "on": true }));
    common::expect_fact_where(&fixture.harness, GOOD, group_switch(), |p| p["on_count"] == json!(1)).await;
    assert!(common::retained_payload(&fixture.harness, LOOP, &group_switch()).is_none(), "the looping group is not set up");
}

#[tokio::test]
async fn a_group_chain_is_allowed() {
    const OUTER: &str = "/helpers/outer_lights";
    const INNER: &str = "/helpers/inner_lights";

    let config = HelpersConfig::new("/helpers")
        .with_group(GroupConfig::new(
            OUTER,
            "Outer Lights",
            GroupKind::Light,
            vec![GroupMember::light_group(INNER)],
        ))
        .with_group(GroupConfig::new(
            INNER,
            "Inner Lights",
            GroupKind::Light,
            vec![GroupMember::light(LAMP_A)],
        ));

    config
        .validate()
        .expect("a chain is acyclic and therefore valid");

    let harness = TestHarness::new();
    let app = common::helpers_app(config).expect("a chain builds");
    common::mount_helpers(&harness, app)
        .await
        .expect("both groups mount");

    for path in [OUTER, INNER] {
        let initial = common::expect_fact(&harness, path, group_light()).await;
        assert_eq!(initial["member_count"], json!(1), "{path}: {initial}");
        assert_eq!(initial["unknown_count"], json!(1), "{path}: {initial}");
        assert!(
            common::retained_payload(&harness, path, &group_light()).is_some(),
            "{path} must publish a retained initial fact"
        );
    }
}

#[tokio::test]
async fn a_member_sent_but_not_answered_in_time_is_reported_as_not_answering_never_as_failed() {
    let harness = TestHarness::new();
    // The lamps take longer to answer than the caller gives the group: each one acts, but its
    // answer comes after the group must reply.
    let (stub_app, mut stub_state, _stub_principal) = common::stub_device_with_delay(
        "stub-devices",
        "/home/outside",
        &[LAMP_A, LAMP_B],
        Duration::from_millis(900),
    )
    .expect("stub device builds");
    let app = common::helpers_app(HelpersConfig::new("/helpers").with_group(two_light_group()))
        .expect("helpers adapter builds");
    common::mount_helpers(&harness, app)
        .await
        .expect("helpers adapter mounts");
    harness
        .mount_app(stub_app)
        .await
        .expect("stub device mounts");

    let event = harness
        .request_as(&PrincipalId::root(), GROUP, switch(), json!({ "on": true }), 600)
        .await
        .expect("the group request is submitted");
    let summary = response_payload(&event).clone();

    assert_eq!(summary["failed"], json!(0), "{summary}");
    assert_eq!(summary["no_answer"], json!(2), "{summary}");
    assert_eq!(summary["member_count"], json!(2), "{summary}");
    for lamp in [LAMP_A, LAMP_B] {
        let entry = result_for(&summary, lamp);
        assert_eq!(entry["answered"], json!(false), "{entry}");
        let error = entry["error"].as_str().unwrap_or_default();
        assert!(error.contains("may have acted"), "{entry}");
        // The command did reach the lamp.
        assert_eq!(stub_state.count_for(lamp), 1, "{lamp}");
    }
}
