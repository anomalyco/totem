//! Retained last-value map must only ever cache state `Fact`s.
//!
//! Regression for a real lost update: an adapter may answer a Request with a correlated
//! `Response` carrying its own *retained* state schema. The SDK emits that `Response` only
//! after the handler future returns — outside the critical section the handler used to
//! publish its state `Fact`, and from up to 64 handler tasks at once. Both events therefore
//! race for the same `(ThingId, SchemaName)` retained key, and because the map used to accept
//! any event kind, the last writer won: a reply carrying an older value silently overwrote a
//! newer state `Fact` and the retained last value regressed.

use std::sync::Arc;

use serde_json::json;
use totem_core::{
    BusAction, CorrelationId, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, Schema, SchemaName, SchemaPattern,
};

const PATH: &str = "/zone/counter";
const SCHEMA: &str = "helper.counter@1";

fn allow_all(bus: &EventBus, who: &PrincipalId) {
    for action in [
        BusAction::Emit,
        BusAction::Receive,
        BusAction::Request,
        BusAction::Spawn,
        BusAction::Mount,
        BusAction::Approve,
        BusAction::RegisterSchema,
    ] {
        bus.grants()
            .add_grant(Grant::new(
                who.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("grant is accepted");
    }
}

/// A bus with one Thing at [`PATH`] owning a retained [`SCHEMA`].
fn bus_with_retained_thing() -> (Arc<EventBus>, totem_core::ThingId, SchemaName) {
    let bus = EventBus::new("bus-retained-kind");
    let root = PrincipalId::root();
    allow_all(&bus, &root);

    let schema_name = SchemaName::parse(SCHEMA).expect("schema name parses");
    bus.schemas()
        .register(
            Schema::new(schema_name.clone(), json!({}))
                .with_retained(true)
                .with_ephemeral(false),
        )
        .expect("schema registers");

    let thing_id = bus
        .paths()
        .register(
            Path::new(PATH).expect("path parses"),
            vec![schema_name.clone()],
            Vec::new(),
        )
        .expect("thing mounts");

    (bus, thing_id, schema_name)
}

fn fact(thing_id: totem_core::ThingId, schema: &SchemaName, value: i64) -> Event {
    Event::fact(
        thing_id,
        Path::new(PATH).expect("path parses"),
        schema.clone(),
        json!({ "value": value }),
        PrincipalId::root(),
        Origin::Human,
    )
}

fn response(thing_id: totem_core::ThingId, schema: &SchemaName, value: i64) -> Event {
    let mut event = fact(thing_id, schema, value);
    event.kind = EventKind::Response {
        correlation_id: CorrelationId::mint(),
    };
    event
}

fn request(thing_id: totem_core::ThingId, schema: &SchemaName, value: i64) -> Event {
    let mut event = fact(thing_id, schema, value);
    event.kind = EventKind::Request {
        correlation_id: CorrelationId::mint(),
        deadline_ms: 1_000,
    };
    event
}

#[test]
fn a_response_on_a_retained_schema_never_becomes_the_retained_last_value() {
    let (bus, thing_id, schema) = bus_with_retained_thing();

    bus.emit(fact(thing_id, &schema, 5))
        .expect("state Fact emits");
    assert_eq!(
        bus.retained_event(thing_id, &schema)
            .expect("retained")
            .payload["value"],
        json!(5)
    );

    // A reply carrying an older value must not overwrite the newer state Fact.
    bus.emit(response(thing_id, &schema, 1))
        .expect("Response emits");
    let retained = bus.retained_event(thing_id, &schema).expect("retained");
    assert_eq!(
        retained.payload["value"],
        json!(5),
        "a Response must never become the retained last value: {retained:?}"
    );
    assert!(
        matches!(retained.kind, EventKind::Fact),
        "the retained entry must still be the state Fact, got {:?}",
        retained.kind
    );
}

#[test]
fn a_request_never_reaches_the_retained_map_and_emit_refuses_one_outright() {
    let (bus, thing_id, schema) = bus_with_retained_thing();

    bus.emit(fact(thing_id, &schema, 7))
        .expect("state Fact emits");

    // H-1a: a Request may never travel through `emit()` — it has to be routed to a handler,
    // registered as a pending waiter and bounded by its deadline, which only `request()` does.
    let err = bus
        .emit(request(thing_id, &schema, 1))
        .expect_err("emit() must refuse an EventKind::Request");
    assert!(
        matches!(err, totem_core::CoreError::Denied(_)),
        "expected CoreError::Denied, got {err:?}"
    );
    assert!(
        err.to_string().contains("request()"),
        "the denial must name the request path, got: {err}"
    );

    let retained = bus.retained_event(thing_id, &schema).expect("retained");
    assert_eq!(retained.payload["value"], json!(7), "{retained:?}");
    assert!(matches!(retained.kind, EventKind::Fact));

    // And the pure decision agrees: even if a Request ever reached the retained step, it is
    // never the cached last value.
    let schema_desc = bus.schemas().get(&schema).expect("schema is registered");
    assert_eq!(
        totem_core::kernel::decide_retained_update(&schema_desc, &EventKind::Request {
            correlation_id: CorrelationId::mint(),
            deadline_ms: 1_000,
        }, true),
        totem_core::kernel::RetainedUpdate::Skip,
        "a Request must never become the retained last value"
    );
}

#[test]
fn concurrent_state_facts_and_stale_responses_never_regress_the_retained_value() {
    let (bus, thing_id, schema) = bus_with_retained_thing();

    // The state Facts are published in a strictly increasing order (the handler-side critical
    // section), while 64 replies carrying older values of the same retained schema are emitted
    // concurrently from other threads — exactly what the SDK's request dispatcher does when it
    // emits a correlated Response after a handler future returns. No reply may ever win the
    // retained key, so the last value must stay the newest Fact.
    let mut workers = Vec::new();
    for n in 1..=64i64 {
        let bus = Arc::clone(&bus);
        let schema = schema.clone();
        workers.push(std::thread::spawn(move || {
            bus.emit(response(thing_id, &schema, n))
                .expect("Response emits");
        }));
    }
    for n in 1..=64i64 {
        bus.emit(fact(thing_id, &schema, n))
            .expect("state Fact emits");
    }
    for worker in workers {
        worker.join().expect("worker joins");
    }

    let retained = bus.retained_event(thing_id, &schema).expect("retained");
    assert!(
        matches!(retained.kind, EventKind::Fact),
        "a Response must never win the retained key, got {:?}",
        retained.kind
    );
    assert_eq!(
        retained.payload["value"],
        json!(64),
        "the retained last value must be the newest state Fact: {retained:?}"
    );
}
