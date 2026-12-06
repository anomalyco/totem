//! A device that reports its new state while it is still answering the change has confirmed
//! it (decision 0013).
//!
//! HomeKit accessories never push a writer's own change back, so their integration reads the
//! device again and reports what it read before it answers. The bus entered the change as
//! delivered only once the answer came back, after that report, so no report ever confirmed it:
//! the device read as unsettled for good, and a family member's scene asked to lock a door that
//! was locked and to close a garage door that was closed, every time.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, Route, RouteFilter, Schema, SchemaName, SchemaPattern, SubscriberClass, ThingId,
};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn allow(who: &PrincipalId, action: BusAction) -> Grant {
    Grant::new(
        who.clone(),
        action,
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Any,
        GrantEffect::Allow,
        PrincipalId::root(),
    )
}

/// A hub with one switch whose integration, asked for a change, first reports `report` and
/// then answers. Returns the bus, the switch and the person who asks.
fn hub(report: Value) -> (Arc<EventBus>, ThingId, PrincipalId) {
    let bus = EventBus::new("report-while-answering");
    let switch = SchemaName::parse("switch@1").unwrap();
    bus.schemas().register(Schema::new(switch.clone(), json!({})).with_retained(true)).unwrap();
    bus.schemas().register(Schema::new(SchemaName::parse("ack@1").unwrap(), json!({}))).unwrap();
    let owner = PrincipalId::new("/adapters/switches").unwrap();
    bus.grants().register_principal(owner.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    for action in [BusAction::Receive, BusAction::Emit] {
        bus.grants().add_grant(allow(&owner, action)).unwrap();
    }
    let person = PrincipalId::new("/principals/person").unwrap();
    bus.grants().register_principal(person.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Receive, BusAction::Request] {
        bus.grants().add_grant(allow(&person, action)).unwrap();
    }
    let lamp = bus
        .paths()
        .register_owned(p("/switches/lamp"), vec![switch.clone()], vec![switch.clone()], owner.clone())
        .unwrap();
    bus.emit(Event::fact(lamp, p("/switches/lamp"), switch.clone(), json!({ "on": false }), owner.clone(), Origin::Adapter))
        .unwrap();

    let sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(lamp), SchemaPattern::Exact(switch.clone())),
        DeliveryClass::Latest { capacity: 4 },
    ));
    let answering = Arc::clone(&bus);
    tokio::spawn(async move {
        while let Some(delivery) = sub.recv().await {
            if !matches!(delivery.event.kind, totem_core::EventKind::Request { .. }) {
                continue;
            }
            // What the device says now, read before answering.
            answering
                .emit(Event::fact(lamp, p("/switches/lamp"), switch.clone(), report.clone(), owner.clone(), Origin::Adapter))
                .unwrap();
            let _ = answering.emit(Event::response_to(
                &delivery.event,
                SchemaName::parse("ack@1").unwrap(),
                json!({ "ok": true }),
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });
    (bus, lamp, person)
}

async fn turn_on(bus: &Arc<EventBus>, lamp: ThingId, person: PrincipalId) {
    let switch = SchemaName::parse("switch@1").unwrap();
    tokio::time::timeout(
        Duration::from_secs(10),
        bus.request(Event::request(lamp, p("/switches/lamp"), switch, json!({ "on": true }), 5_000, person, Origin::Human)),
    )
    .await
    .expect("answered")
    .expect("a request");
}

#[tokio::test]
async fn a_report_made_while_answering_that_shows_the_change_settles_the_device() {
    let (bus, lamp, person) = hub(json!({ "on": true }));
    turn_on(&bus, lamp, person).await;
    assert!(bus.change_settled(lamp), "the device reported the change it was asked for");
}

#[tokio::test]
async fn a_report_made_while_answering_that_shows_the_old_state_does_not() {
    let (bus, lamp, person) = hub(json!({ "on": false }));
    turn_on(&bus, lamp, person).await;
    assert!(!bus.change_settled(lamp), "the device has not shown the change yet");
}
