//! The adapter that owns a Critical Thing hears the requests sent to it, even when the Thing
//! was mounted after the adapter's own grants (as every device is on a hub's first run).

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, SafetyClass, Schema,
    SchemaName, SchemaPattern, SubscriberClass,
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

#[tokio::test]
async fn the_owner_of_a_new_critical_thing_hears_a_request_the_requester_may_send() {
    let bus = EventBus::new("owner-hears");
    let lock = SchemaName::parse("lock@1").unwrap();
    bus.schemas()
        .register(Schema::new(lock.clone(), json!({})).with_safety(SafetyClass::Critical))
        .unwrap();
    bus.schemas()
        .register(Schema::new(SchemaName::parse("ack@1").unwrap(), json!({})))
        .unwrap();

    let owner = PrincipalId::new("/adapters/locks").unwrap();
    bus.grants()
        .register_principal(owner.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    for action in [BusAction::Receive, BusAction::Emit] {
        bus.grants().add_grant(allow(&owner, action)).unwrap();
    }
    let person = PrincipalId::new("/principals/person").unwrap();
    bus.grants()
        .register_principal(person.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    bus.grants().add_grant(allow(&person, BusAction::Receive)).unwrap();
    // The person may act on this lock: a grant pinned to it, written after it was mounted.
    std::thread::sleep(Duration::from_millis(2));
    let door = bus
        .paths()
        .register_owned(p("/locks/front"), vec![lock.clone()], vec![lock.clone()], owner.clone())
        .unwrap();
    std::thread::sleep(Duration::from_millis(2));
    bus.grants()
        .add_grant(Grant::new(
            person.clone(),
            BusAction::Request,
            GrantTarget::Thing(door),
            SchemaPattern::Exact(lock.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(door), SchemaPattern::Exact(lock.clone())),
        DeliveryClass::Latest { capacity: 4 },
    ));
    let bus_owner = Arc::clone(&bus);
    let answering = owner.clone();
    tokio::spawn(async move {
        if let Some(delivery) = sub.recv().await {
            let _ = bus_owner.emit(Event::response_to(
                &delivery.event,
                SchemaName::parse("ack@1").unwrap(),
                json!({ "ok": true }),
                answering,
                Origin::Adapter,
            ));
        }
    });

    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        bus.request(Event::request(
            door,
            p("/locks/front"),
            lock,
            json!({ "locked": true }),
            1_000,
            person,
            Origin::Human,
        )),
    )
    .await
    .expect("answered in time")
    .unwrap();
    assert!(
        matches!(outcome.kind, EventKind::Response { .. }),
        "the lock's own adapter must hear the request: {outcome:?}"
    );
}
