//! End-to-end tests for Z-Wave network management through a simulated Z-Wave JS Server:
//! the hub's controller Thing (`/zwave/controller`) takes `zwave.controller@1` requests,
//! the adapter sends the exact `controller.*` frames, follows the server's events, publishes
//! `zwave.controller_status@1`, and mounts or retires devices as they are added or removed.
//!
//! 1. S2 inclusion: grant (a downgrade is refused first) and a five-digit PIN (bad PINs are
//!    refused without a frame), then `node added` mounts a lock that is `lock@1` only.
//! 2. A device added before its interview mounts when its `ready` event arrives.
//! 3. Exclusion: `node removed` retires the Thing's identity.
//! 4. Cancelling an inclusion (at a prompt this cancels the S2 bootstrap); illegal and weak
//!    requests never reach the server.
//! 5. Route rebuild progress and completion, on current and older servers.
//! 6. Malformed controller events and refused commands leave the session usable.
//! 7. A reconnect resumes what the server's snapshot says is in progress; servers before
//!    schema 8 refuse inclusion without a frame.

use std::time::Duration;

use serde_json::{json, Value};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, Path, PrincipalId, SchemaName, SchemaPattern, ThingId,
};
use totem_adapter_sdk::TestHarness;
use totem_adapter_zwave::mock::{MockZwaveServer, RecordedControllerCommand};
use totem_adapter_zwave::{
    build_zwave_adapter, lock, zwave_controller, zwave_controller_status, ZwaveConfig, ZwaveNode,
    ZwaveValue, CC_BINARY_SWITCH, CC_DOOR_LOCK,
};

const WAIT: Duration = Duration::from_secs(5);
const CONTROLLER: &str = "/zwave/controller";
const PARTIAL_DSK: &str = "-12345-23456-34567-45678-56789-01234-65535";

// ---------------------------------------------------------------------------
// Fixtures and helpers
// ---------------------------------------------------------------------------

fn door_lock_node(node_id: u16) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Front door".to_string()),
        ready: Some(true),
        manufacturer_id: Some(0x0129),
        product_type: Some(0x0007),
        product_id: Some(0x0001),
        values: vec![
            ZwaveValue::new(CC_DOOR_LOCK, 0, "currentMode").with_value(json!(255)),
            ZwaveValue::new(CC_DOOR_LOCK, 0, "targetMode").with_value(json!(255)),
        ],
        ..Default::default()
    }
}

fn switch_node(node_id: u16) -> ZwaveNode {
    ZwaveNode {
        node_id,
        name: Some("Porch light".to_string()),
        ready: Some(true),
        values: vec![
            ZwaveValue::new(CC_BINARY_SWITCH, 0, "currentValue").with_value(json!(false)),
            ZwaveValue::new(CC_BINARY_SWITCH, 0, "targetValue").with_value(json!(false)),
        ],
        ..Default::default()
    }
}

fn config_for(mock: &MockZwaveServer) -> ZwaveConfig {
    ZwaveConfig::default()
        .with_server_url(mock.ws_url())
        .with_egress_cidrs(["127.0.0.0/8"])
        .with_backoff(Duration::from_millis(20), Duration::from_millis(120))
        .with_request_timeout(Duration::from_secs(2))
        .with_connect_timeout(Duration::from_secs(2))
        .with_confirm_window(Duration::from_millis(300))
}

async fn wait_for_sync(mock: &MockZwaveServer, target: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while mock.sync_count() < target {
        assert!(
            tokio::time::Instant::now() < deadline,
            "mock z-wave js server never completed {target} start_listening handshake(s)"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_thing(harness: &TestHarness, path: &str) -> ThingId {
    let parsed = Path::new(path).expect("valid test path");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some(id) = harness.bus().paths().resolve(&parsed) {
            return id;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Thing '{path}' was never mounted"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_thing_id_change(harness: &TestHarness, path: &str, previous: ThingId) {
    let parsed = Path::new(path).expect("valid test path");
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if harness
            .bus()
            .paths()
            .resolve(&parsed)
            .is_some_and(|current| current != previous)
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Thing '{path}' never received a new ThingId"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Awaits a `zwave.controller_status@1` Fact equal to `expected`, skipping earlier ones.
async fn wait_for_status(harness: &TestHarness, expected: Value) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "the controller status never became {expected}"
        );
        let fact = harness
            .next_fact_matching(CONTROLLER, zwave_controller_status(), remaining)
            .await
            .unwrap_or_else(|_| panic!("the controller status never became {expected}"));
        if fact.payload == expected {
            return;
        }
    }
}

/// Mounts the adapter against `mock` and pins the grants a Critical controller Thing needs:
/// root may send `zwave.controller@1`, the adapter may receive it.
async fn start(mock: &MockZwaveServer) -> TestHarness {
    let harness = TestHarness::new();
    let app = build_zwave_adapter(config_for(mock)).expect("build the adapter");
    let adapter = app.manifest().principal.clone();
    harness.mount_app(app).await.expect("mount the adapter");
    wait_for_sync(mock, 1).await;
    wait_for_thing(&harness, CONTROLLER).await;
    pin(
        &harness,
        &PrincipalId::root(),
        BusAction::Request,
        CONTROLLER,
        zwave_controller(),
    );
    pin(
        &harness,
        &adapter,
        BusAction::Receive,
        CONTROLLER,
        zwave_controller(),
    );
    pin(
        &harness,
        &PrincipalId::root(),
        BusAction::Receive,
        CONTROLLER,
        zwave_controller(),
    );
    wait_for_status(&harness, json!({ "phase": "idle" })).await;
    harness
}

fn pin(
    harness: &TestHarness,
    who: &PrincipalId,
    action: BusAction,
    path: &str,
    schema: SchemaName,
) {
    harness
        .pin_path(who, action, path, SchemaPattern::Exact(schema))
        .expect("pin grant");
}

/// Sends one controller request as root and returns `(schema, payload)` of the answer.
async fn ask(harness: &TestHarness, payload: Value) -> (SchemaName, Value) {
    let response = harness
        .request(CONTROLLER, zwave_controller(), payload)
        .await
        .expect("the controller request is answered");
    (response.schema, response.payload)
}

async fn ask_ok(harness: &TestHarness, payload: Value) -> Value {
    let (schema, body) = ask(harness, payload.clone()).await;
    assert_eq!(
        schema,
        zwave_controller_status(),
        "{payload} was refused: {body}"
    );
    body
}

async fn ask_refused(harness: &TestHarness, payload: Value) -> Value {
    let (schema, body) = ask(harness, payload.clone()).await;
    assert_eq!(
        schema,
        schemas::adapter_error(),
        "{payload} must be refused, got {body}"
    );
    body
}

fn commands(mock: &MockZwaveServer) -> Vec<RecordedControllerCommand> {
    mock.recorded_controller_commands()
}

fn command_names(mock: &MockZwaveServer) -> Vec<String> {
    commands(mock).into_iter().map(|c| c.command).collect()
}

// ---------------------------------------------------------------------------
// 1. S2 inclusion with grant and PIN
// ---------------------------------------------------------------------------

#[tokio::test]
async fn s2_inclusion_with_grant_and_pin_mounts_the_lock_as_critical() {
    let mock = MockZwaveServer::start().await;
    let harness = start(&mock).await;

    let body = ask_ok(
        &harness,
        json!({ "action": "begin_inclusion", "strategy": "security_s2" }),
    )
    .await;
    assert_eq!(
        body,
        json!({ "phase": "including", "strategy": "security_s2" })
    );
    let sent = commands(&mock);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].command, "controller.begin_inclusion");
    assert_eq!(sent[0].frame["options"], json!({ "strategy": 4 }));

    mock.push_controller_event("inclusion started", json!({ "strategy": 4 }));
    mock.push_controller_event("node found", json!({ "node": { "id": 9 } }));
    mock.push_controller_event("inclusion stopped", json!({}));
    mock.push_controller_event(
        "grant security classes",
        json!({ "requested": { "securityClasses": [0, 1, 2], "clientSideAuth": false } }),
    );
    wait_for_status(
        &harness,
        json!({
            "phase": "awaiting_grant",
            "strategy": "security_s2",
            "requested_classes": ["s2_unauthenticated", "s2_authenticated", "s2_access_control"],
            "client_side_auth": false
        }),
    )
    .await;

    // Dropping S2 Access Control from a lock is refused unless approved, and nothing is sent.
    let refused = ask_refused(
        &harness,
        json!({ "action": "grant_security_classes", "classes": ["s2_unauthenticated"] }),
    )
    .await;
    assert_eq!(refused["code"], json!("downgrade_not_approved"));
    // A class the device never asked for is refused too.
    let refused = ask_refused(
        &harness,
        json!({ "action": "grant_security_classes", "classes": ["s2_access_control", "s2_authenticated", "s2_unauthenticated", "s0_legacy"] }),
    )
    .await;
    assert_eq!(refused["code"], json!("class_not_requested"));
    // A PIN before the PIN prompt is refused.
    let refused = ask_refused(
        &harness,
        json!({ "action": "enter_dsk_pin", "pin": "54321" }),
    )
    .await;
    assert_eq!(refused["code"], json!("illegal_transition"));
    assert_eq!(command_names(&mock), ["controller.begin_inclusion"]);

    let body = ask_ok(
        &harness,
        json!({
            "action": "grant_security_classes",
            "classes": ["s2_access_control", "s2_authenticated", "s2_unauthenticated"]
        }),
    )
    .await;
    assert_eq!(body["phase"], json!("bootstrapping"));
    let grant = commands(&mock).pop().expect("the grant was sent");
    assert_eq!(grant.command, "controller.grant_security_classes");
    assert_eq!(
        grant.frame["inclusionGrant"],
        json!({ "securityClasses": [0, 1, 2], "clientSideAuth": false })
    );

    mock.push_controller_event("validate dsk and enter pin", json!({ "dsk": PARTIAL_DSK }));
    wait_for_status(
        &harness,
        json!({ "phase": "awaiting_dsk_pin", "strategy": "security_s2", "partial_dsk": PARTIAL_DSK }),
    )
    .await;

    // Bad PINs never reach the server, and the answer never repeats them.
    for bad in [
        json!("1234"),
        json!("123456"),
        json!("70000"),
        json!("12a45"),
        json!(54321),
    ] {
        let refused = ask_refused(&harness, json!({ "action": "enter_dsk_pin", "pin": bad })).await;
        let text = refused.to_string();
        for digits in ["70000", "54321", "123456"] {
            assert!(
                !text.contains(digits),
                "the refusal repeats the PIN: {text}"
            );
        }
    }
    assert_eq!(
        command_names(&mock),
        [
            "controller.begin_inclusion",
            "controller.grant_security_classes"
        ]
    );

    let body = ask_ok(
        &harness,
        json!({ "action": "enter_dsk_pin", "pin": "01234" }),
    )
    .await;
    assert_eq!(body["phase"], json!("bootstrapping"));
    assert!(
        !body.to_string().contains("01234"),
        "the status never carries the PIN: {body}"
    );
    let pin = commands(&mock).pop().expect("the PIN was sent");
    assert_eq!(pin.command, "controller.validate_dsk_and_enter_pin");
    assert_eq!(pin.frame["pin"], json!("01234"), "leading zeros are kept");
    assert!(
        !format!("{pin:?}").contains("01234"),
        "a recorded command never prints the PIN"
    );

    mock.push_node_added(door_lock_node(9), false);
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "node_added", "node_id": 9, "low_security": false } }),
    )
    .await;
    wait_for_thing(&harness, "/zwave/node/9").await;

    // The added lock is Critical and answers `lock@1` only: no Standard switch path to a bolt.
    let response = harness
        .request("/zwave/node/9", schemas::switch(), json!({ "on": false }))
        .await
        .expect("the switch request is answered");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("schema_not_accepted"));
    let thing = harness
        .bus()
        .paths()
        .resolve(&Path::new("/zwave/node/9").unwrap())
        .expect("mounted");
    let record = harness.bus().paths().get(thing).expect("registered");
    assert_eq!(
        record.schemas_accepted,
        vec![lock()],
        "the added lock must accept lock@1 only"
    );
    assert!(mock.recorded_set_values().is_empty());

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 2. Added before the interview, mounted when ready
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_device_added_before_its_interview_mounts_when_ready() {
    let mock = MockZwaveServer::start().await;
    let harness = start(&mock).await;

    ask_ok(&harness, json!({ "action": "begin_inclusion" })).await;
    mock.push_controller_event("inclusion started", json!({ "strategy": 0 }));
    // A real server reports the node before it has interviewed it: no values yet.
    mock.push_node_added(
        ZwaveNode {
            node_id: 5,
            ..Default::default()
        },
        true,
    );
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "node_added", "node_id": 5, "low_security": true } }),
    )
    .await;
    assert!(harness
        .bus()
        .paths()
        .resolve(&Path::new("/zwave/node/5").unwrap())
        .is_none());

    mock.push_node_ready(switch_node(5));
    wait_for_thing(&harness, "/zwave/node/5").await;
    let response = harness
        .request("/zwave/node/5", schemas::switch(), json!({ "on": true }))
        .await
        .expect("the new switch answers");
    assert_eq!(response.schema, schemas::switch());

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Exclusion
// ---------------------------------------------------------------------------

#[tokio::test]
async fn exclusion_retires_the_removed_node() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![switch_node(2)]);
    let harness = start(&mock).await;
    let original = wait_for_thing(&harness, "/zwave/node/2").await;

    let body = ask_ok(&harness, json!({ "action": "begin_exclusion" })).await;
    assert_eq!(body, json!({ "phase": "excluding" }));
    assert_eq!(command_names(&mock), ["controller.begin_exclusion"]);
    // Nothing else may start while excluding.
    let refused = ask_refused(&harness, json!({ "action": "begin_inclusion" })).await;
    assert_eq!(refused["code"], json!("illegal_transition"));

    mock.push_controller_event("exclusion started", json!({}));
    mock.push_node_excluded(2);
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "node_removed", "node_id": 2 } }),
    )
    .await;
    wait_for_thing_id_change(&harness, "/zwave/node/2", original).await;
    mock.push_controller_event("exclusion stopped", json!({}));

    let response = harness
        .request("/zwave/node/2", schemas::switch(), json!({ "on": true }))
        .await
        .expect("the request is answered");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("unknown_thing"));
    assert!(mock.recorded_set_values().is_empty());

    // Stopping an exclusion that already ended is refused without a frame.
    let refused = ask_refused(&harness, json!({ "action": "stop_exclusion" })).await;
    assert_eq!(refused["code"], json!("illegal_transition"));
    assert_eq!(command_names(&mock), ["controller.begin_exclusion"]);

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 4. Cancel, illegal and weak requests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cancelled_inclusion_returns_to_idle_and_refuses_late_steps() {
    let mock = MockZwaveServer::start().await;
    let harness = start(&mock).await;

    // Weak or insecure inclusion needs an explicit yes.
    let refused = ask_refused(
        &harness,
        json!({ "action": "begin_inclusion", "strategy": "insecure" }),
    )
    .await;
    assert_eq!(refused["code"], json!("weak_security_not_approved"));
    let refused = ask_refused(&harness, json!({ "action": "stop_inclusion" })).await;
    assert_eq!(refused["code"], json!("illegal_transition"));
    let refused = ask_refused(&harness, json!({ "action": "make_coffee" })).await;
    assert_ne!(refused["code"], json!("illegal_transition"));
    assert!(
        commands(&mock).is_empty(),
        "nothing refused reaches the server"
    );

    ask_ok(
        &harness,
        json!({ "action": "begin_inclusion", "strategy": "security_s2" }),
    )
    .await;
    mock.push_controller_event(
        "grant security classes",
        json!({ "requested": { "securityClasses": [2], "clientSideAuth": false } }),
    );
    wait_for_status(
        &harness,
        json!({
            "phase": "awaiting_grant",
            "strategy": "security_s2",
            "requested_classes": ["s2_access_control"],
            "client_side_auth": false
        }),
    )
    .await;

    // At a prompt the controller has already left inclusion mode: cancelling means
    // cancelling the S2 bootstrap (KEXFailType BootstrappingCanceled).
    let body = ask_ok(&harness, json!({ "action": "stop_inclusion" })).await;
    assert_eq!(
        body,
        json!({ "phase": "idle", "last": { "kind": "inclusion_stopped" } })
    );
    let cancel = commands(&mock).pop().expect("the cancel was sent");
    assert_eq!(cancel.command, "controller.cancel_secure_bootstrap_s2");
    assert_eq!(cancel.frame["reason"], json!(6));

    // A late PIN prompt after the cancel is not followed. The exclusion events after it are
    // a marker: once their status arrives, the prompt before them was handled.
    mock.push_controller_event("validate dsk and enter pin", json!({ "dsk": PARTIAL_DSK }));
    mock.push_controller_event("exclusion started", json!({}));
    wait_for_status(
        &harness,
        json!({ "phase": "excluding", "last": { "kind": "inclusion_stopped" } }),
    )
    .await;
    mock.push_controller_event("exclusion stopped", json!({}));
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "exclusion_stopped" } }),
    )
    .await;
    let refused = ask_refused(
        &harness,
        json!({ "action": "enter_dsk_pin", "pin": "11111" }),
    )
    .await;
    assert_eq!(refused["code"], json!("illegal_transition"));

    // Before any device answers, stopping inclusion mode is the cancel.
    ask_ok(&harness, json!({ "action": "begin_inclusion" })).await;
    ask_ok(&harness, json!({ "action": "stop_inclusion" })).await;
    assert_eq!(
        command_names(&mock),
        [
            "controller.begin_inclusion",
            "controller.cancel_secure_bootstrap_s2",
            "controller.begin_inclusion",
            "controller.stop_inclusion"
        ]
    );

    // An approved insecure inclusion is sent with its strategy code.
    ask_ok(
        &harness,
        json!({ "action": "begin_inclusion", "strategy": "insecure", "allow_weak_security": true }),
    )
    .await;
    let last = commands(&mock).pop().expect("sent");
    assert_eq!(last.command, "controller.begin_inclusion");
    assert_eq!(last.frame["options"], json!({ "strategy": 2 }));
    mock.push_controller_event("inclusion failed", json!({}));
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "inclusion_failed" } }),
    )
    .await;

    mock.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 5. Route rebuilding
// ---------------------------------------------------------------------------

#[tokio::test]
async fn route_rebuild_reports_progress_and_completion() {
    let mock = MockZwaveServer::start().await;
    mock.set_nodes(vec![switch_node(2), switch_node(3)]);
    let harness = start(&mock).await;

    let body = ask_ok(
        &harness,
        json!({ "action": "begin_rebuilding_routes", "include_sleeping": true }),
    )
    .await;
    assert_eq!(
        body,
        json!({ "phase": "rebuilding_routes", "route_progress": {} })
    );
    let sent = commands(&mock).pop().expect("sent");
    assert_eq!(sent.command, "controller.begin_rebuilding_routes");
    assert_eq!(sent.frame["options"], json!({ "includeSleeping": true }));

    mock.push_controller_event(
        "rebuild routes progress",
        json!({ "progress": { "2": "done", "3": "pending" } }),
    );
    wait_for_status(
        &harness,
        json!({ "phase": "rebuilding_routes", "route_progress": { "2": "done", "3": "pending" } }),
    )
    .await;
    mock.push_controller_event(
        "rebuild routes done",
        json!({ "result": { "2": "done", "3": "failed" } }),
    );
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "routes_rebuilt", "result": { "2": "done", "3": "failed" } } }),
    )
    .await;

    // Start again, then stop.
    ask_ok(&harness, json!({ "action": "begin_rebuilding_routes" })).await;
    let body = ask_ok(&harness, json!({ "action": "stop_rebuilding_routes" })).await;
    assert_eq!(
        body,
        json!({ "phase": "idle", "last": { "kind": "route_rebuild_stopped" } })
    );
    assert_eq!(
        command_names(&mock),
        [
            "controller.begin_rebuilding_routes",
            "controller.begin_rebuilding_routes",
            "controller.stop_rebuilding_routes"
        ]
    );

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn older_servers_heal_the_network_instead() {
    // A server whose schema predates the rename gets the old command names up front.
    let old = MockZwaveServer::start().await;
    old.set_schema_versions(0, 31);
    let harness = start(&old).await;
    ask_ok(&harness, json!({ "action": "begin_rebuilding_routes" })).await;
    old.push_controller_event(
        "heal network progress",
        json!({ "progress": { "2": "pending" } }),
    );
    wait_for_status(
        &harness,
        json!({ "phase": "rebuilding_routes", "route_progress": { "2": "pending" } }),
    )
    .await;
    ask_ok(&harness, json!({ "action": "stop_rebuilding_routes" })).await;
    // Before schema 40 there is no bootstrap cancel: stopping at a prompt is refused without
    // a frame, and the prompt stays answerable.
    ask_ok(&harness, json!({ "action": "begin_inclusion" })).await;
    old.push_controller_event(
        "grant security classes",
        json!({ "requested": { "securityClasses": [0], "clientSideAuth": false } }),
    );
    wait_for_status(
        &harness,
        json!({
            "phase": "awaiting_grant",
            "strategy": "default",
            "requested_classes": ["s2_unauthenticated"],
            "client_side_auth": false,
            "last": { "kind": "route_rebuild_stopped" }
        }),
    )
    .await;
    let refused = ask_refused(&harness, json!({ "action": "stop_inclusion" })).await;
    assert_eq!(refused["code"], json!("server_too_old"));
    let body = ask_ok(
        &harness,
        json!({ "action": "grant_security_classes", "classes": ["s2_unauthenticated"] }),
    )
    .await;
    assert_eq!(body["phase"], json!("bootstrapping"));
    assert_eq!(
        command_names(&old),
        [
            "controller.begin_healing_network",
            "controller.stop_healing_network",
            "controller.begin_inclusion",
            "controller.grant_security_classes"
        ]
    );
    old.shutdown();
    harness.shutdown();

    // A server that claims a newer schema but does not know the new name falls back once.
    let confused = MockZwaveServer::start().await;
    confused.set_unknown_command("controller.begin_rebuilding_routes");
    let harness = start(&confused).await;
    let body = ask_ok(&harness, json!({ "action": "begin_rebuilding_routes" })).await;
    assert_eq!(body["phase"], json!("rebuilding_routes"));
    assert_eq!(
        command_names(&confused),
        [
            "controller.begin_rebuilding_routes",
            "controller.begin_healing_network"
        ]
    );
    confused.push_controller_event("heal network done", json!({ "result": { "2": "done" } }));
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "routes_rebuilt", "result": { "2": "done" } } }),
    )
    .await;
    confused.shutdown();
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// 6. Malformed events and refused commands
// ---------------------------------------------------------------------------

#[tokio::test]
async fn malformed_controller_events_and_refusals_leave_the_session_usable() {
    let mock = MockZwaveServer::start().await;
    let harness = start(&mock).await;

    ask_ok(
        &harness,
        json!({ "action": "begin_inclusion", "strategy": "security_s2" }),
    )
    .await;
    for (name, args) in [
        (
            "grant security classes",
            json!({ "requested": { "securityClasses": "all" } }),
        ),
        (
            "grant security classes",
            json!({ "requested": { "securityClasses": [9] } }),
        ),
        ("validate dsk and enter pin", json!({ "dsk": "not-a-dsk" })),
        ("validate dsk and enter pin", json!({})),
        ("node added", json!({ "node": "nine" })),
        ("node removed", json!({ "node": { "nodeId": -4 } })),
        ("rebuild routes progress", json!({ "progress": 7 })),
    ] {
        mock.push_controller_event(name, args);
    }
    // A well-formed event after them is a marker: once its status arrives, every malformed
    // event before it was handled, and none of them moved the session.
    mock.push_controller_event("node found", json!({ "node": { "id": 9 } }));
    wait_for_status(
        &harness,
        json!({ "phase": "bootstrapping", "strategy": "security_s2" }),
    )
    .await;
    let refused = ask_refused(
        &harness,
        json!({ "action": "enter_dsk_pin", "pin": "11111" }),
    )
    .await;
    assert_eq!(refused["code"], json!("illegal_transition"));
    let body = ask_ok(&harness, json!({ "action": "stop_inclusion" })).await;
    assert_eq!(body["phase"], json!("idle"));
    assert_eq!(
        command_names(&mock),
        ["controller.begin_inclusion", "controller.stop_inclusion"]
    );

    // The device was already found, so its security prompt still arrives. It is shown, and
    // it can be cancelled, instead of leaving the device waiting until it joins unprotected.
    mock.push_controller_event(
        "grant security classes",
        json!({ "requested": { "securityClasses": [2], "clientSideAuth": false } }),
    );
    wait_for_status(
        &harness,
        json!({
            "phase": "awaiting_grant",
            "strategy": "default",
            "requested_classes": ["s2_access_control"],
            "client_side_auth": false,
            "last": { "kind": "inclusion_stopped" }
        }),
    )
    .await;
    // A refused cancel leaves the prompt in place.
    mock.set_controller_result(Some(json!({ "success": false })));
    let refused = ask_refused(&harness, json!({ "action": "stop_inclusion" })).await;
    assert_eq!(refused["code"], json!("controller_command_failed"));
    mock.set_controller_result(None);
    let body = ask_ok(&harness, json!({ "action": "stop_inclusion" })).await;
    assert_eq!(body["phase"], json!("idle"));
    assert_eq!(
        command_names(&mock)[2..],
        [
            "controller.cancel_secure_bootstrap_s2",
            "controller.cancel_secure_bootstrap_s2"
        ]
    );

    // A refused stop does not claim anything stopped.
    ask_ok(&harness, json!({ "action": "begin_exclusion" })).await;
    mock.push_controller_event("node removed", json!({ "node": { "nodeId": 40 } }));
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "node_removed", "node_id": 40 } }),
    )
    .await;
    ask_ok(&harness, json!({ "action": "begin_exclusion" })).await;
    mock.set_controller_result(Some(json!({ "success": false })));
    let refused = ask_refused(&harness, json!({ "action": "stop_exclusion" })).await;
    assert_eq!(refused["code"], json!("controller_command_failed"));
    mock.set_controller_result(None);
    wait_for_status(
        &harness,
        json!({ "phase": "excluding", "last": { "kind": "node_removed", "node_id": 40 } }),
    )
    .await;
    ask_ok(&harness, json!({ "action": "stop_exclusion" })).await;
    ask_ok(&harness, json!({ "action": "begin_inclusion" })).await;
    ask_ok(&harness, json!({ "action": "stop_inclusion" })).await;

    // A server that refuses a command leaves the session where it was.
    mock.set_controller_result(Some(json!({ "success": false })));
    let refused = ask_refused(&harness, json!({ "action": "begin_exclusion" })).await;
    assert_eq!(refused["code"], json!("controller_command_failed"));
    wait_for_status(
        &harness,
        json!({ "phase": "idle", "last": { "kind": "inclusion_stopped" } }),
    )
    .await;
    mock.set_controller_result(None);
    let body = ask_ok(&harness, json!({ "action": "begin_exclusion" })).await;
    assert_eq!(body["phase"], json!("excluding"));

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn a_reconnect_resumes_what_the_server_says_is_in_progress() {
    let mock = MockZwaveServer::start().await;
    let harness = start(&mock).await;

    ask_ok(&harness, json!({ "action": "begin_exclusion" })).await;
    // The server is still in exclusion mode when the connection drops.
    mock.set_controller_state(Some(
        json!({ "inclusionState": 2, "isRebuildingRoutes": false }),
    ));
    mock.drop_active_connections();
    wait_for_sync(&mock, 2).await;
    // While disconnected nothing is in progress on this client's side; the new connection
    // resumes the server's exclusion mode, so it can still be stopped.
    wait_for_status(&harness, json!({ "phase": "idle" })).await;
    wait_for_status(&harness, json!({ "phase": "excluding" })).await;
    let body = ask_ok(&harness, json!({ "action": "stop_exclusion" })).await;
    assert_eq!(
        body,
        json!({ "phase": "idle", "last": { "kind": "exclusion_stopped" } })
    );
    assert_eq!(
        command_names(&mock),
        ["controller.begin_exclusion", "controller.stop_exclusion"]
    );

    // A server that reports nothing in progress resumes as idle.
    mock.set_controller_state(Some(
        json!({ "inclusionState": 0, "isRebuildingRoutes": false }),
    ));
    mock.drop_active_connections();
    wait_for_sync(&mock, 3).await;
    wait_for_status(&harness, json!({ "phase": "idle" })).await;
    let body = ask_ok(&harness, json!({ "action": "begin_inclusion" })).await;
    assert_eq!(body, json!({ "phase": "including", "strategy": "default" }));

    mock.shutdown();
    harness.shutdown();
}

#[tokio::test]
async fn servers_before_schema_8_refuse_inclusion_without_a_frame() {
    let mock = MockZwaveServer::start().await;
    mock.set_schema_versions(0, 7);
    let harness = start(&mock).await;

    let refused = ask_refused(
        &harness,
        json!({ "action": "begin_inclusion", "strategy": "security_s2" }),
    )
    .await;
    assert_eq!(refused["code"], json!("server_too_old"));
    assert!(commands(&mock).is_empty());
    // Exclusion still works on such a server.
    ask_ok(&harness, json!({ "action": "begin_exclusion" })).await;
    assert_eq!(command_names(&mock), ["controller.begin_exclusion"]);

    mock.shutdown();
    harness.shutdown();
}
