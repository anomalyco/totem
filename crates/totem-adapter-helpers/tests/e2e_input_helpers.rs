//! End-to-end proof of every INPUT HELPER kind over a real hardened `totem-core` bus.
//!
//! Covers `InputBoolean`, `InputNumber`, `InputSelect` and `Counter`: their startup retained
//! state, their validated Requests, the Facts they emit, the errors they answer with, and the
//! fact that a rejected Request never changes state. Every assertion goes through the bus
//! (observed Facts, correlated Responses, and `totem-core`'s retained last-value map).
//!
//! Every Request payload this adapter accepts — including the `switch@1` shape an input
//! boolean mirrors — rejects unknown fields, so a typo is answered with `adapter.error@1`
//! instead of being silently ignored.

mod common;

use std::time::Duration;

use serde_json::{json, Value};
use totem_adapter_helpers::config::HelpersConfig;
use totem_adapter_helpers::counter::CounterConfig;
use totem_adapter_helpers::input_boolean::InputBooleanConfig;
use totem_adapter_helpers::input_number::InputNumberConfig;
use totem_adapter_helpers::input_select::InputSelectConfig;
use totem_adapter_helpers::schemas;
use totem_adapter_sdk::schemas::{adapter_error, switch};
use totem_adapter_sdk::{SdkResult, TestHarness};
use totem_core::{Event, EventKind, SchemaName};

/// How long a "nothing must arrive" assertion waits.
const QUIET: Duration = Duration::from_millis(250);

// ---------------------------------------------------------------------------
// Private scaffolding
// ---------------------------------------------------------------------------

/// Boots a harness with a Helpers adapter built from `config` and waits for full readiness.
async fn boot(config: HelpersConfig) -> SdkResult<TestHarness> {
    let harness = TestHarness::new();
    let app = common::helpers_app(config)?;
    common::mount_helpers(&harness, app).await?;
    Ok(harness)
}

/// Reads the retained payload for `(path, schema)`, failing loudly when there is none.
fn retained(harness: &TestHarness, path: &str, schema: &SchemaName) -> Value {
    common::retained_payload(harness, path, schema)
        .unwrap_or_else(|| panic!("no retained {schema} payload is held for {path}"))
}

/// Asserts `event` is a correlated `Response` and returns its payload.
fn response_payload<'a>(event: &'a Event, what: &str) -> &'a Value {
    match event.kind {
        EventKind::Response { .. } => &event.payload,
        ref other => panic!("{what}: expected a correlated Response, got {other:?}"),
    }
}

/// Asserts `event` is a correlated `adapter.error@1` Response carrying `expected_code`.
fn assert_adapter_error(event: &Event, expected_code: &str, what: &str) {
    let payload = response_payload(event, what);
    assert_eq!(
        event.schema,
        adapter_error(),
        "{what}: a rejected Request must answer with adapter.error@1, got {}",
        event.schema
    );
    assert_eq!(
        payload["ok"],
        json!(false),
        "{what}: adapter.error@1 must report ok == false, got {payload}"
    );
    assert_eq!(
        payload["code"],
        json!(expected_code),
        "{what}: wrong error code, payload was {payload}"
    );
}

/// Reads a finite JSON number from `payload[field]`.
fn number(payload: &Value, field: &str) -> f64 {
    payload[field]
        .as_f64()
        .unwrap_or_else(|| panic!("field '{field}' is not a number in {payload}"))
}

/// Reads a JSON integer from `payload[field]`.
fn integer(payload: &Value, field: &str) -> i64 {
    payload[field]
        .as_i64()
        .unwrap_or_else(|| panic!("field '{field}' is not an integer in {payload}"))
}

/// Reads a JSON string from `payload[field]`.
fn text<'a>(payload: &'a Value, field: &str) -> &'a str {
    payload[field]
        .as_str()
        .unwrap_or_else(|| panic!("field '{field}' is not a string in {payload}"))
}

/// Reads a JSON boolean from `payload[field]`.
fn boolean(payload: &Value, field: &str) -> bool {
    payload[field]
        .as_bool()
        .unwrap_or_else(|| panic!("field '{field}' is not a boolean in {payload}"))
}

/// Sends a `helper.number.request@1` Request and returns the correlated answer.
async fn number_request(harness: &TestHarness, path: &str, payload: Value) -> SdkResult<Event> {
    harness
        .request(path, schemas::helper_number_request(), payload)
        .await
}

/// Sends a `helper.select.request@1` Request and returns the correlated answer.
async fn select_request(harness: &TestHarness, path: &str, payload: Value) -> SdkResult<Event> {
    harness
        .request(path, schemas::helper_select_request(), payload)
        .await
}

/// Sends a `helper.counter.request@1` Request and returns the correlated answer.
async fn counter_request(harness: &TestHarness, path: &str, payload: Value) -> SdkResult<Event> {
    harness
        .request(path, schemas::helper_counter_request(), payload)
        .await
}

// ---------------------------------------------------------------------------
// InputBoolean
// ---------------------------------------------------------------------------

/// Every input helper publishes the name the person gave it, exactly as it was typed, so the
/// hub never has to guess capitals from the path (`/helpers/guest-mode` is "Guest mode", not
/// "Guest Mode").
#[tokio::test]
async fn every_input_helper_publishes_its_name_exactly_as_given() {
    let harness = boot(
        HelpersConfig::new("/helpers")
            .with_input_boolean(InputBooleanConfig::new("/helpers/guest-mode", "Guest mode", false))
            .with_input_number(InputNumberConfig::new("/helpers/target", "Target temp", 0.0, 30.0, 0.5, 20.0))
            .with_input_select(InputSelectConfig::new(
                "/helpers/mode",
                "House mode",
                vec!["home".to_owned(), "away".to_owned()],
            ))
            .with_counter(CounterConfig::new("/helpers/visits", "visits by the cat"))
            .with_timer(totem_adapter_helpers::timer::TimerConfig::new("/helpers/tea", "Tea timer", 240.0)),
    )
    .await
    .expect("boot");
    let name = SchemaName::parse("name@1").expect("name@1");
    for (path, given) in [
        ("/helpers/guest-mode", "Guest mode"),
        ("/helpers/target", "Target temp"),
        ("/helpers/mode", "House mode"),
        ("/helpers/visits", "visits by the cat"),
        ("/helpers/tea", "Tea timer"),
    ] {
        assert_eq!(retained(&harness, path, &name), json!({ "name": given }), "{path}");
    }
}

#[tokio::test]
async fn input_boolean_starts_with_its_retained_state() {
    let path = "/helpers/guest_mode";
    let harness = boot(
        HelpersConfig::new("/helpers").with_input_boolean(InputBooleanConfig::new(
            path,
            "Guest Mode",
            false,
        )),
    )
    .await
    .expect("adapter mounts");

    let helper = common::expect_fact(&harness, path, schemas::helper_boolean()).await;
    assert_eq!(helper, json!({ "on": false }), "startup helper.boolean@1");

    let mirror = common::expect_fact(&harness, path, switch()).await;
    assert_eq!(mirror, json!({ "on": false }), "startup switch@1 mirror");

    // Both views are retained, so a Flow attaching later still sees the initial value.
    assert_eq!(
        retained(&harness, path, &schemas::helper_boolean()),
        json!({ "on": false })
    );
    assert_eq!(retained(&harness, path, &switch()), json!({ "on": false }));
}

#[tokio::test]
async fn input_boolean_accepts_switch_requests_and_mirrors_both_schemas() {
    let path = "/helpers/guest_mode";
    let harness = boot(
        HelpersConfig::new("/helpers").with_input_boolean(InputBooleanConfig::new(
            path,
            "Guest Mode",
            false,
        )),
    )
    .await
    .expect("adapter mounts");
    harness.drain_events();

    let answered = harness
        .request(path, switch(), json!({ "on": true }))
        .await
        .expect("request is routed");
    let payload = response_payload(&answered, "switch@1 on:true");
    assert!(boolean(payload, "on"), "response payload was {payload}");
    assert_eq!(
        answered.schema,
        switch(),
        "response uses the request schema"
    );

    common::expect_fact_where(&harness, path, schemas::helper_boolean(), |p| {
        p["on"] == json!(true)
    })
    .await;
    common::expect_fact_where(&harness, path, switch(), |p| p["on"] == json!(true)).await;
    assert_eq!(
        retained(&harness, path, &schemas::helper_boolean()),
        json!({ "on": true })
    );

    // The same helper also answers its own schema, and both mirrors flip back together.
    harness.drain_events();
    let answered = harness
        .request(path, schemas::helper_boolean(), json!({ "on": false }))
        .await
        .expect("request is routed");
    let payload = response_payload(&answered, "helper.boolean@1 on:false");
    assert!(!boolean(payload, "on"), "response payload was {payload}");
    assert_eq!(answered.schema, schemas::helper_boolean());

    common::expect_fact_where(&harness, path, schemas::helper_boolean(), |p| {
        p["on"] == json!(false)
    })
    .await;
    common::expect_fact_where(&harness, path, switch(), |p| p["on"] == json!(false)).await;
    assert_eq!(
        retained(&harness, path, &schemas::helper_boolean()),
        json!({ "on": false })
    );
    assert_eq!(retained(&harness, path, &switch()), json!({ "on": false }));
}

#[tokio::test]
async fn input_boolean_rejects_an_unknown_field_without_changing_state() {
    let path = "/helpers/guest_mode";
    let harness = boot(
        HelpersConfig::new("/helpers").with_input_boolean(InputBooleanConfig::new(
            path,
            "Guest Mode",
            false,
        )),
    )
    .await
    .expect("adapter mounts");
    harness.drain_events();

    // `helper.boolean@1` is the helper's own strict schema: an unknown field is a typo, never
    // a silently ignored no-op.
    let answered = harness
        .request(
            path,
            schemas::helper_boolean(),
            json!({ "on": true, "bogus": 1 }),
        )
        .await
        .expect("request is routed");
    assert_adapter_error(
        &answered,
        "invalid_payload",
        "helper.boolean@1 with a bogus field",
    );

    assert_eq!(
        retained(&harness, path, &schemas::helper_boolean()),
        json!({ "on": false }),
        "a rejected Request must leave the held value untouched"
    );
    common::assert_no_fact(&harness, path, schemas::helper_boolean(), QUIET).await;
}

#[tokio::test]
async fn input_boolean_rejects_a_malformed_switch_payload_without_changing_state() {
    let path = "/helpers/guest_mode";
    let harness = boot(
        HelpersConfig::new("/helpers").with_input_boolean(InputBooleanConfig::new(
            path,
            "Guest Mode",
            false,
        )),
    )
    .await
    .expect("adapter mounts");
    harness.drain_events();

    let answered = harness
        .request(path, switch(), json!({ "on": "yes" }))
        .await
        .expect("request is routed");
    assert_adapter_error(
        &answered,
        "invalid_payload",
        "switch@1 with a non-boolean 'on'",
    );

    assert_eq!(
        retained(&harness, path, &schemas::helper_boolean()),
        json!({ "on": false })
    );
    common::assert_no_fact(&harness, path, switch(), QUIET).await;
}

#[tokio::test]
async fn input_boolean_writes_the_value_already_held_emit_nothing() {
    let path = "/helpers/guest_mode";
    let harness = boot(
        HelpersConfig::new("/helpers").with_input_boolean(InputBooleanConfig::new(
            path,
            "Guest Mode",
            true,
        )),
    )
    .await
    .expect("adapter mounts");
    harness.drain_events();

    let answered = harness
        .request(path, switch(), json!({ "on": true }))
        .await
        .expect("request is routed");
    let payload = response_payload(&answered, "repeated switch@1 on:true");
    assert!(boolean(payload, "on"), "response payload was {payload}");

    // The retained state already carries the value, so a no-op write must not start an event
    // storm on either mirror.
    common::assert_no_fact(&harness, path, schemas::helper_boolean(), QUIET).await;
    common::assert_no_fact(&harness, path, switch(), QUIET).await;
    assert_eq!(
        retained(&harness, path, &schemas::helper_boolean()),
        json!({ "on": true })
    );
}

#[tokio::test]
async fn input_boolean_rejects_an_unknown_field_on_a_switch_request() {
    let path = "/helpers/guest_mode";
    let harness = boot(
        HelpersConfig::new("/helpers").with_input_boolean(InputBooleanConfig::new(
            path,
            "Guest Mode",
            false,
        )),
    )
    .await
    .expect("adapter mounts");
    harness.drain_events();

    let answered = harness
        .request(path, switch(), json!({ "on": true, "bogus": 1 }))
        .await
        .expect("request is routed");
    assert_adapter_error(&answered, "invalid_payload", "switch@1 with a bogus field");

    assert_eq!(
        retained(&harness, path, &schemas::helper_boolean()),
        json!({ "on": false })
    );
    common::assert_no_fact(&harness, path, switch(), QUIET).await;
}

// ---------------------------------------------------------------------------
// InputNumber
// ---------------------------------------------------------------------------

/// The bounded `helper.number@1` used by the number tests: 0.0..=10.0 in 0.5 steps, starting at 1.0.
fn target_number(path: &str) -> InputNumberConfig {
    InputNumberConfig::new(path, "Target Brightness", 0.0, 10.0, 0.5, 1.0).with_unit("%")
}

#[tokio::test]
async fn input_number_starts_with_its_retained_state_and_bounds() {
    let path = "/helpers/target";
    let harness = boot(HelpersConfig::new("/helpers").with_input_number(target_number(path)))
        .await
        .expect("adapter mounts");

    let state = common::expect_fact(&harness, path, schemas::helper_number()).await;
    assert_eq!(number(&state, "value"), 1.0, "initial value in {state}");
    assert_eq!(number(&state, "min"), 0.0);
    assert_eq!(number(&state, "max"), 10.0);
    assert_eq!(number(&state, "step"), 0.5);
    assert_eq!(text(&state, "unit"), "%");

    let held = retained(&harness, path, &schemas::helper_number());
    assert_eq!(number(&held, "value"), 1.0);
    assert_eq!(text(&held, "unit"), "%");
}

#[tokio::test]
async fn input_number_set_is_bounded_snapped_and_retained() {
    let path = "/helpers/target";
    let harness = boot(HelpersConfig::new("/helpers").with_input_number(target_number(path)))
        .await
        .expect("adapter mounts");
    harness.drain_events();

    // 2.3 is not on the 0.5 grid anchored at min 0.0; it snaps to 2.5.
    let answered = number_request(&harness, path, json!({ "action": "set", "value": 2.3 }))
        .await
        .expect("request is routed");
    let payload = response_payload(&answered, "set 2.3");
    assert_eq!(
        answered.schema,
        schemas::helper_number(),
        "answers with its state schema"
    );
    assert_eq!(
        number(payload, "value"),
        2.5,
        "snapped response in {payload}"
    );

    let fact = common::expect_fact_where(&harness, path, schemas::helper_number(), |p| {
        p["value"] == json!(2.5)
    })
    .await;
    assert_eq!(number(&fact, "value"), 2.5);
    assert_eq!(
        number(
            &retained(&harness, path, &schemas::helper_number()),
            "value"
        ),
        2.5
    );

    // An out-of-range `set` is rejected rather than clamped, and changes nothing.
    harness.drain_events();
    let answered = number_request(&harness, path, json!({ "action": "set", "value": 11.0 }))
        .await
        .expect("request is routed");
    assert_adapter_error(&answered, "out_of_range", "set 11.0 above max");

    common::assert_no_fact(&harness, path, schemas::helper_number(), QUIET).await;
    assert_eq!(
        number(
            &retained(&harness, path, &schemas::helper_number()),
            "value"
        ),
        2.5,
        "a rejected set must leave the held value untouched"
    );
}

#[tokio::test]
async fn input_number_set_below_min_is_rejected_without_changing_state() {
    let path = "/helpers/target";
    let harness = boot(HelpersConfig::new("/helpers").with_input_number(target_number(path)))
        .await
        .expect("adapter mounts");
    harness.drain_events();

    let answered = number_request(&harness, path, json!({ "action": "set", "value": -0.5 }))
        .await
        .expect("request is routed");
    assert_adapter_error(&answered, "out_of_range", "set -0.5 below min");

    common::assert_no_fact(&harness, path, schemas::helper_number(), QUIET).await;
    assert_eq!(
        number(
            &retained(&harness, path, &schemas::helper_number()),
            "value"
        ),
        1.0
    );
}

#[tokio::test]
async fn input_number_increment_and_decrement_clamp_at_the_bounds() {
    let path = "/helpers/target";
    let harness = boot(HelpersConfig::new("/helpers").with_input_number(target_number(path)))
        .await
        .expect("adapter mounts");

    // Climb to the top bound: from 9.5 one increment lands exactly on max 10.0.
    let answered = number_request(&harness, path, json!({ "action": "set", "value": 9.5 }))
        .await
        .expect("request is routed");
    assert_eq!(number(response_payload(&answered, "set 9.5"), "value"), 9.5);

    let answered = number_request(&harness, path, json!({ "action": "increment" }))
        .await
        .expect("request is routed");
    assert_eq!(
        number(response_payload(&answered, "increment at 9.5"), "value"),
        10.0,
        "an increment past the bound must saturate at max"
    );
    common::expect_fact_where(&harness, path, schemas::helper_number(), |p| {
        p["value"] == json!(10.0)
    })
    .await;

    // A further increment cannot move the value, so it must emit nothing at all.
    harness.drain_events();
    let answered = number_request(&harness, path, json!({ "action": "increment" }))
        .await
        .expect("request is routed");
    assert_eq!(
        number(response_payload(&answered, "increment at max"), "value"),
        10.0
    );
    common::assert_no_fact(&harness, path, schemas::helper_number(), QUIET).await;
    assert_eq!(
        number(
            &retained(&harness, path, &schemas::helper_number()),
            "value"
        ),
        10.0
    );

    // Walk down to the bottom bound: from 0.5 one decrement lands exactly on min 0.0.
    let answered = number_request(&harness, path, json!({ "action": "set", "value": 0.5 }))
        .await
        .expect("request is routed");
    assert_eq!(number(response_payload(&answered, "set 0.5"), "value"), 0.5);

    let answered = number_request(&harness, path, json!({ "action": "decrement" }))
        .await
        .expect("request is routed");
    assert_eq!(
        number(response_payload(&answered, "decrement at 0.5"), "value"),
        0.0,
        "a decrement past the bound must saturate at min"
    );
    common::expect_fact_where(&harness, path, schemas::helper_number(), |p| {
        p["value"] == json!(0.0)
    })
    .await;

    harness.drain_events();
    let answered = number_request(&harness, path, json!({ "action": "decrement" }))
        .await
        .expect("request is routed");
    assert_eq!(
        number(response_payload(&answered, "decrement at min"), "value"),
        0.0
    );
    common::assert_no_fact(&harness, path, schemas::helper_number(), QUIET).await;
    assert_eq!(
        number(
            &retained(&harness, path, &schemas::helper_number()),
            "value"
        ),
        0.0
    );
}

#[tokio::test]
async fn input_number_rejects_non_finite_and_missing_values() {
    let path = "/helpers/target";
    let harness = boot(HelpersConfig::new("/helpers").with_input_number(target_number(path)))
        .await
        .expect("adapter mounts");
    harness.drain_events();

    let rejected: [(&str, Value, &str); 5] = [
        (
            "set with no value",
            json!({ "action": "set" }),
            "missing_value",
        ),
        (
            "set with a null value",
            json!({ "action": "set", "value": null }),
            "missing_value",
        ),
        (
            "set with a string value",
            json!({ "action": "set", "value": "bright" }),
            "invalid_payload",
        ),
        (
            "set with an unknown field",
            json!({ "action": "set", "value": 2.0, "bogus": 1 }),
            "invalid_payload",
        ),
        (
            "an unknown action",
            json!({ "action": "nudge", "value": 2.0 }),
            "invalid_payload",
        ),
    ];

    for (what, payload, code) in rejected {
        let answered = number_request(&harness, path, payload)
            .await
            .expect("request is routed");
        assert_adapter_error(&answered, code, what);
        assert_eq!(
            number(
                &retained(&harness, path, &schemas::helper_number()),
                "value"
            ),
            1.0,
            "{what} must leave the held value untouched"
        );
    }

    common::assert_no_fact(&harness, path, schemas::helper_number(), QUIET).await;
}

// ---------------------------------------------------------------------------
// InputSelect
// ---------------------------------------------------------------------------

/// The allowlisted `helper.select@1` used by the select tests.
fn mode_select(path: &str) -> InputSelectConfig {
    InputSelectConfig::new(
        path,
        "House Mode",
        vec![
            "Home".to_owned(),
            "Away".to_owned(),
            "Night".to_owned(),
            "Vacation".to_owned(),
        ],
    )
    .with_initial("Home")
}

#[tokio::test]
async fn input_select_starts_with_its_retained_option_and_allowlist() {
    let path = "/helpers/mode";
    let harness = boot(HelpersConfig::new("/helpers").with_input_select(mode_select(path)))
        .await
        .expect("adapter mounts");

    let state = common::expect_fact(&harness, path, schemas::helper_select()).await;
    assert_eq!(text(&state, "option"), "Home", "initial option in {state}");
    assert_eq!(
        state["options"],
        json!(["Home", "Away", "Night", "Vacation"]),
        "the retained Fact carries the whole allowlist"
    );

    let held = retained(&harness, path, &schemas::helper_select());
    assert_eq!(text(&held, "option"), "Home");
    assert_eq!(
        held["options"],
        json!(["Home", "Away", "Night", "Vacation"])
    );
}

#[tokio::test]
async fn input_select_enforces_its_allowlist() {
    let path = "/helpers/mode";
    let harness = boot(HelpersConfig::new("/helpers").with_input_select(mode_select(path)))
        .await
        .expect("adapter mounts");
    harness.drain_events();

    let answered = select_request(
        &harness,
        path,
        json!({ "action": "select", "option": "Night" }),
    )
    .await
    .expect("request is routed");
    let payload = response_payload(&answered, "select Night");
    assert_eq!(answered.schema, schemas::helper_select());
    assert_eq!(
        text(payload, "option"),
        "Night",
        "response payload was {payload}"
    );

    let fact = common::expect_fact_where(&harness, path, schemas::helper_select(), |p| {
        p["option"] == json!("Night")
    })
    .await;
    assert_eq!(
        fact["options"],
        json!(["Home", "Away", "Night", "Vacation"]),
        "every state Fact repeats the allowlist"
    );
    assert_eq!(
        text(
            &retained(&harness, path, &schemas::helper_select()),
            "option"
        ),
        "Night"
    );

    // An option off the allowlist is refused and changes nothing.
    harness.drain_events();
    let answered = select_request(
        &harness,
        path,
        json!({ "action": "select", "option": "Party" }),
    )
    .await
    .expect("request is routed");
    assert_adapter_error(&answered, "unknown_option", "select Party");

    common::assert_no_fact(&harness, path, schemas::helper_select(), QUIET).await;
    assert_eq!(
        text(
            &retained(&harness, path, &schemas::helper_select()),
            "option"
        ),
        "Night",
        "a rejected select must leave the held option untouched"
    );
}

#[tokio::test]
async fn input_select_rejects_a_select_without_an_option() {
    let path = "/helpers/mode";
    let harness = boot(HelpersConfig::new("/helpers").with_input_select(mode_select(path)))
        .await
        .expect("adapter mounts");
    harness.drain_events();

    let answered = select_request(&harness, path, json!({ "action": "select" }))
        .await
        .expect("request is routed");
    assert_adapter_error(&answered, "missing_value", "select with no option");

    common::assert_no_fact(&harness, path, schemas::helper_select(), QUIET).await;
    assert_eq!(
        text(
            &retained(&harness, path, &schemas::helper_select()),
            "option"
        ),
        "Home"
    );
}

#[tokio::test]
async fn input_select_next_and_previous_wrap() {
    let path = "/helpers/mode";
    let harness = boot(HelpersConfig::new("/helpers").with_input_select(mode_select(path)))
        .await
        .expect("adapter mounts");

    // The helper starts on the first option, so stepping backwards wraps to the last.
    let answered = select_request(&harness, path, json!({ "action": "previous" }))
        .await
        .expect("request is routed");
    assert_eq!(
        text(response_payload(&answered, "previous from Home"), "option"),
        "Vacation"
    );
    common::expect_fact_where(&harness, path, schemas::helper_select(), |p| {
        p["option"] == json!("Vacation")
    })
    .await;
    assert_eq!(
        text(
            &retained(&harness, path, &schemas::helper_select()),
            "option"
        ),
        "Vacation"
    );

    // From the last option, stepping forwards wraps back to the first.
    harness.drain_events();
    let answered = select_request(&harness, path, json!({ "action": "next" }))
        .await
        .expect("request is routed");
    assert_eq!(
        text(response_payload(&answered, "next from Vacation"), "option"),
        "Home"
    );
    common::expect_fact_where(&harness, path, schemas::helper_select(), |p| {
        p["option"] == json!("Home")
    })
    .await;
    assert_eq!(
        text(
            &retained(&harness, path, &schemas::helper_select()),
            "option"
        ),
        "Home"
    );

    // Walking forwards inside the allowlist is plain and never leaves it.
    let answered = select_request(&harness, path, json!({ "action": "next" }))
        .await
        .expect("request is routed");
    assert_eq!(
        text(response_payload(&answered, "next from Home"), "option"),
        "Away"
    );
}

// ---------------------------------------------------------------------------
// Counter
// ---------------------------------------------------------------------------

/// The bounded `helper.counter@1` used by the counter tests: 0..=3 in steps of 1, starting at 0.
fn bounded_counter(path: &str) -> CounterConfig {
    CounterConfig::new(path, "Doorbell Presses")
        .with_initial(0)
        .with_step(1)
        .with_bounds(Some(0), Some(3))
}

#[tokio::test]
async fn counter_starts_with_its_retained_state_and_bounds() {
    let path = "/helpers/presses";
    let harness = boot(HelpersConfig::new("/helpers").with_counter(bounded_counter(path)))
        .await
        .expect("adapter mounts");

    let state = common::expect_fact(&harness, path, schemas::helper_counter()).await;
    assert_eq!(integer(&state, "value"), 0, "initial value in {state}");
    assert_eq!(integer(&state, "step"), 1);
    assert_eq!(integer(&state, "min"), 0);
    assert_eq!(integer(&state, "max"), 3);

    let held = retained(&harness, path, &schemas::helper_counter());
    assert_eq!(integer(&held, "value"), 0);
    assert_eq!(integer(&held, "max"), 3);
}

#[tokio::test]
async fn counter_increments_decrements_and_resets_within_bounds() {
    let path = "/helpers/presses";
    let harness = boot(HelpersConfig::new("/helpers").with_counter(bounded_counter(path)))
        .await
        .expect("adapter mounts");

    // Three increments, each proving the retained Fact moved.
    for expected in 1..=3 {
        let answered = counter_request(&harness, path, json!({ "action": "increment" }))
            .await
            .expect("request is routed");
        assert_eq!(answered.schema, schemas::helper_counter());
        assert_eq!(
            integer(response_payload(&answered, "increment"), "value"),
            expected
        );
        common::expect_fact_where(&harness, path, schemas::helper_counter(), |p| {
            p["value"] == json!(expected)
        })
        .await;
        assert_eq!(
            integer(
                &retained(&harness, path, &schemas::helper_counter()),
                "value"
            ),
            expected
        );
    }

    // A fourth increment is fully absorbed by max, so it answers with the unchanged state and
    // emits nothing.
    harness.drain_events();
    let answered = counter_request(&harness, path, json!({ "action": "increment" }))
        .await
        .expect("request is routed");
    assert_eq!(
        integer(response_payload(&answered, "increment at max"), "value"),
        3,
        "an increment past max must clamp"
    );
    common::assert_no_fact(&harness, path, schemas::helper_counter(), QUIET).await;
    assert_eq!(
        integer(
            &retained(&harness, path, &schemas::helper_counter()),
            "value"
        ),
        3
    );

    // Three decrements walk back down to min.
    for expected in (0..=2).rev() {
        let answered = counter_request(&harness, path, json!({ "action": "decrement" }))
            .await
            .expect("request is routed");
        assert_eq!(
            integer(response_payload(&answered, "decrement"), "value"),
            expected
        );
        common::expect_fact_where(&harness, path, schemas::helper_counter(), |p| {
            p["value"] == json!(expected)
        })
        .await;
    }

    // One more decrement is absorbed by min and emits nothing.
    harness.drain_events();
    let answered = counter_request(&harness, path, json!({ "action": "decrement" }))
        .await
        .expect("request is routed");
    assert_eq!(
        integer(response_payload(&answered, "decrement at min"), "value"),
        0,
        "a decrement past min must clamp"
    );
    common::assert_no_fact(&harness, path, schemas::helper_counter(), QUIET).await;
    assert_eq!(
        integer(
            &retained(&harness, path, &schemas::helper_counter()),
            "value"
        ),
        0
    );

    // Move off the configured initial value so `reset` is observable, then reset.
    let answered = counter_request(&harness, path, json!({ "action": "increment" }))
        .await
        .expect("request is routed");
    assert_eq!(
        integer(response_payload(&answered, "increment to 1"), "value"),
        1
    );

    harness.drain_events();
    let answered = counter_request(&harness, path, json!({ "action": "reset" }))
        .await
        .expect("request is routed");
    assert_eq!(
        integer(response_payload(&answered, "reset"), "value"),
        0,
        "reset returns to the configured initial"
    );
    common::expect_fact_where(&harness, path, schemas::helper_counter(), |p| {
        p["value"] == json!(0)
    })
    .await;
    assert_eq!(
        integer(
            &retained(&harness, path, &schemas::helper_counter()),
            "value"
        ),
        0
    );
}

#[tokio::test]
async fn counter_honours_a_per_request_step_and_rejects_a_bad_one() {
    let path = "/helpers/visits";
    let harness = boot(
        HelpersConfig::new("/helpers").with_counter(
            CounterConfig::new(path, "Visits")
                .with_initial(0)
                .with_step(1),
        ),
    )
    .await
    .expect("adapter mounts");
    harness.drain_events();

    // A per-request step moves the value by that step for this Request only.
    let answered = counter_request(&harness, path, json!({ "action": "increment", "step": 2 }))
        .await
        .expect("request is routed");
    assert_eq!(
        integer(response_payload(&answered, "increment step 2"), "value"),
        2
    );
    let fact = common::expect_fact_where(&harness, path, schemas::helper_counter(), |p| {
        p["value"] == json!(2)
    })
    .await;
    assert_eq!(
        integer(&fact, "step"),
        1,
        "the retained state keeps reporting the configured default step"
    );

    // A step below one is refused and changes nothing.
    harness.drain_events();
    for (what, payload) in [
        (
            "increment step 0",
            json!({ "action": "increment", "step": 0 }),
        ),
        (
            "increment step -1",
            json!({ "action": "increment", "step": -1 }),
        ),
        (
            "decrement step 0",
            json!({ "action": "decrement", "step": 0 }),
        ),
    ] {
        let answered = counter_request(&harness, path, payload)
            .await
            .expect("request is routed");
        assert_adapter_error(&answered, "invalid_request", what);
        assert_eq!(
            integer(
                &retained(&harness, path, &schemas::helper_counter()),
                "value"
            ),
            2,
            "{what} must leave the held value untouched"
        );
    }
    common::assert_no_fact(&harness, path, schemas::helper_counter(), QUIET).await;
}

#[tokio::test]
async fn counter_rejects_an_unknown_action_and_field_without_changing_state() {
    let path = "/helpers/visits";
    let harness = boot(
        HelpersConfig::new("/helpers").with_counter(
            CounterConfig::new(path, "Visits")
                .with_initial(4)
                .with_step(1),
        ),
    )
    .await
    .expect("adapter mounts");
    harness.drain_events();

    for (what, payload) in [
        ("an unknown action", json!({ "action": "bump" })),
        (
            "an unknown field",
            json!({ "action": "increment", "bogus": 1 }),
        ),
    ] {
        let answered = counter_request(&harness, path, payload)
            .await
            .expect("request is routed");
        assert_adapter_error(&answered, "invalid_payload", what);
        assert_eq!(
            integer(
                &retained(&harness, path, &schemas::helper_counter()),
                "value"
            ),
            4,
            "{what} must leave the held value untouched"
        );
    }
    common::assert_no_fact(&harness, path, schemas::helper_counter(), QUIET).await;
}

// ---------------------------------------------------------------------------
// All four kinds on one adapter
// ---------------------------------------------------------------------------

#[tokio::test]
async fn one_adapter_can_host_every_input_helper_kind() {
    let boolean_path = "/helpers/guest_mode";
    let number_path = "/helpers/target";
    let select_path = "/helpers/mode";
    let counter_path = "/helpers/presses";

    let harness = boot(
        HelpersConfig::new("/helpers")
            .with_input_boolean(InputBooleanConfig::new(boolean_path, "Guest Mode", false))
            .with_input_number(target_number(number_path))
            .with_input_select(mode_select(select_path))
            .with_counter(bounded_counter(counter_path)),
    )
    .await
    .expect("adapter mounts");

    // Every kind published its own initial retained Fact at startup.
    let boolean_state =
        common::expect_fact(&harness, boolean_path, schemas::helper_boolean()).await;
    assert_eq!(boolean_state, json!({ "on": false }));
    let number_state = common::expect_fact(&harness, number_path, schemas::helper_number()).await;
    assert_eq!(number(&number_state, "value"), 1.0);
    let select_state = common::expect_fact(&harness, select_path, schemas::helper_select()).await;
    assert_eq!(text(&select_state, "option"), "Home");
    let counter_state =
        common::expect_fact(&harness, counter_path, schemas::helper_counter()).await;
    assert_eq!(integer(&counter_state, "value"), 0);

    // ... and every kind answers its own Request on the same adapter.
    let answered = harness
        .request(boolean_path, switch(), json!({ "on": true }))
        .await
        .expect("boolean request is routed");
    assert!(boolean(response_payload(&answered, "boolean"), "on"));

    let answered = number_request(&harness, number_path, json!({ "action": "increment" }))
        .await
        .expect("number request is routed");
    assert_eq!(number(response_payload(&answered, "number"), "value"), 1.5);

    let answered = select_request(&harness, select_path, json!({ "action": "next" }))
        .await
        .expect("select request is routed");
    assert_eq!(
        text(response_payload(&answered, "select"), "option"),
        "Away"
    );

    let answered = counter_request(&harness, counter_path, json!({ "action": "increment" }))
        .await
        .expect("counter request is routed");
    assert_eq!(integer(response_payload(&answered, "counter"), "value"), 1);

    // One Request does not disturb the other three helpers.
    assert_eq!(
        retained(&harness, boolean_path, &schemas::helper_boolean()),
        json!({ "on": true })
    );
    assert_eq!(
        number(
            &retained(&harness, number_path, &schemas::helper_number()),
            "value"
        ),
        1.5
    );
    assert_eq!(
        text(
            &retained(&harness, select_path, &schemas::helper_select()),
            "option"
        ),
        "Away"
    );
    assert_eq!(
        integer(
            &retained(&harness, counter_path, &schemas::helper_counter()),
            "value"
        ),
        1
    );
}

// ---------------------------------------------------------------------------
// Put back by a scene
// ---------------------------------------------------------------------------

/// A scene keeps what a number, a choice and a counter reported and sends it back as it was:
/// each takes its own state report as a change, within its range and options, and refuses
/// anything else as it would a request.
#[tokio::test]
async fn a_scene_puts_back_a_number_a_choice_and_a_counter_from_what_they_reported() {
    let harness = boot(
        HelpersConfig::new("/helpers")
            .with_input_number(InputNumberConfig::new("/helpers/volume", "Volume", 0.0, 100.0, 1.0, 42.0).with_unit("%"))
            .with_input_select(InputSelectConfig::new(
                "/helpers/mode",
                "House mode",
                vec!["home".into(), "away".into(), "night".into()],
            ))
            .with_counter(CounterConfig::new("/helpers/visits", "Visits").with_bounds(Some(0), Some(10))),
    )
    .await
    .expect("helpers boot");

    let kept = json!({"value": 10.0, "min": 0.0, "max": 100.0, "step": 1.0, "unit": "%"});
    let answer = harness.request("/helpers/volume", schemas::helper_number(), kept).await.expect("sent");
    assert_eq!(number(response_payload(&answer, "number"), "value"), 10.0);
    assert_eq!(number(&retained(&harness, "/helpers/volume", &schemas::helper_number()), "value"), 10.0);
    let outside = json!({"value": 500.0, "min": 0.0, "max": 1000.0, "step": 1.0});
    let refused = harness.request("/helpers/volume", schemas::helper_number(), outside).await.expect("sent");
    assert_adapter_error(&refused, "out_of_range", "a kept value outside the range");

    let choice = json!({"option": "night", "options": ["home", "away", "night"]});
    let answer = harness.request("/helpers/mode", schemas::helper_select(), choice).await.expect("sent");
    assert_eq!(response_payload(&answer, "choice")["option"], json!("night"));
    let gone = json!({"option": "holiday", "options": ["holiday"]});
    let refused = harness.request("/helpers/mode", schemas::helper_select(), gone).await.expect("sent");
    assert_adapter_error(&refused, "unknown_option", "a kept option that is no longer an option");

    let count = json!({"value": 7, "step": 1, "min": 0, "max": 10});
    let answer = harness.request("/helpers/visits", schemas::helper_counter(), count).await.expect("sent");
    assert_eq!(response_payload(&answer, "counter")["value"], json!(7));
    let over = json!({"value": 70, "step": 1});
    let refused = harness.request("/helpers/visits", schemas::helper_counter(), over).await.expect("sent");
    assert_adapter_error(&refused, "out_of_range", "a kept count outside the bounds");
}

/// A number moves by its own step: an amount given with increment or decrement is refused, not
/// silently ignored.
#[tokio::test]
async fn a_number_refuses_an_amount_given_with_a_step() {
    let harness = boot(
        HelpersConfig::new("/helpers")
            .with_input_number(InputNumberConfig::new("/helpers/volume", "Volume", 0.0, 100.0, 1.0, 40.0)),
    )
    .await
    .expect("helpers boot");
    for action in ["increment", "decrement"] {
        let refused = harness
            .request("/helpers/volume", schemas::helper_number_request(), json!({"action": action, "value": 5}))
            .await
            .expect("sent");
        assert_adapter_error(&refused, "invalid_request", action);
    }
    assert_eq!(number(&retained(&harness, "/helpers/volume", &schemas::helper_number()), "value"), 40.0);
}
