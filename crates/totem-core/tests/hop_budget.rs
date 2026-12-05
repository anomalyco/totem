//! A grant's `max_hops` caps the hop budget an event may still carry onward.
//!
//! `hop_count` counts down from `DEFAULT_HOP_COUNT`, so a first-hand request holds the whole
//! budget. A capped grant (an assistant's) must send such a request with the capped budget, not
//! refuse it; a request deep in a chain that still has more than the cap is refused as before.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use totem_core::{
    BusAction, Causality, DeliveryClass, Event, EventBus, EventKind, Grant, GrantConstraints,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, RateLimit,
    RejectionReason, Route, RouteFilter, Schema, SchemaName, SchemaPattern, SubscriberClass,
};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn any() -> GrantTarget {
    GrantTarget::PathGlob(PathGlob::any())
}

fn grant(who: &PrincipalId, action: BusAction, target: GrantTarget, effect: GrantEffect) -> Grant {
    Grant::new(
        who.clone(),
        action,
        target,
        SchemaPattern::Any,
        effect,
        PrincipalId::root(),
    )
}


fn capped_agent(bus: &EventBus, switch: &SchemaName) -> PrincipalId {
    let agent = principal("/principals/assistant");
    bus.grants()
        .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    bus.grants()
        .add_grant(grant(&agent, BusAction::Receive, any(), GrantEffect::Allow))
        .unwrap();
    bus.grants()
        .add_grant(
            Grant::new(
                agent.clone(),
                BusAction::Request,
                any(),
                SchemaPattern::Family(switch.family().to_string()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                max_rate: Some(RateLimit {
                    max_events: 30,
                    window_ms: 60_000,
                    cooldown_ms: None,
                }),
                deny_tainted_llm: true,
                expires_at: None,
                max_hops: Some(4),
            }),
        )
        .unwrap();
    agent
}

#[tokio::test]
async fn a_first_hand_request_under_a_hop_cap_is_sent_with_the_capped_budget() {
    let bus = EventBus::new("hop-cap");
    let switch = schema("switch@1");
    bus.schemas()
        .register(Schema::new(switch.clone(), json!({})))
        .unwrap();
    let owner = principal("/adapters/lights");
    bus.grants()
        .register_principal(owner.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    let light = bus
        .paths()
        .register_owned(p("/lights/porch"), vec![switch.clone()], vec![switch.clone()], owner.clone())
        .unwrap();
    for action in [BusAction::Receive, BusAction::Emit] {
        bus.grants()
            .add_grant(grant(&owner, action, any(), GrantEffect::Allow))
            .unwrap();
    }
    let agent = capped_agent(&bus, &switch);

    let sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(light), SchemaPattern::Exact(switch.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let responder_bus = Arc::clone(&bus);
    let responder = owner.clone();
    let delivered_hops = tokio::spawn(async move {
        let delivery = sub.recv().await.expect("the light hears the request");
        let hops = delivery.event.causality.hop_count;
        let answer = Event::response_to(
            &delivery.event,
            schema("switch@1"),
            json!({"on": true}),
            responder,
            Origin::Adapter,
        );
        responder_bus.emit(answer).unwrap();
        hops
    });

    let request = Event::request(
        light,
        p("/lights/porch"),
        switch.clone(),
        json!({"on": true}),
        2_000,
        agent.clone(),
        Origin::LlmDerived,
    );
    let outcome = bus.request(request).await.unwrap();
    assert!(
        matches!(outcome.kind, EventKind::Response { .. }),
        "an assistant's first-hand request must reach the light, got {outcome:?}"
    );
    let hops = tokio::time::timeout(Duration::from_secs(2), delivered_hops)
        .await
        .unwrap()
        .unwrap();
    assert!(hops < 4, "the request carries at most the capped budget onward, got {hops}");

    // A request deep in a chain still has more budget than the cap allows refused as before.
    let mut chained = Event::request(
        light,
        p("/lights/porch"),
        switch,
        json!({"on": false}),
        2_000,
        agent,
        Origin::LlmDerived,
    );
    chained.causality = Causality::with_hops(10);
    let outcome = bus.request(chained).await.unwrap();
    match outcome.kind {
        EventKind::Rejection {
            reason: RejectionReason::Denied { detail },
            ..
        } => assert!(detail.contains("max_hops"), "{detail}"),
        other => panic!("a chained request over the cap must be refused, got {other:?}"),
    }
}
