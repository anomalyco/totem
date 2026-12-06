//! A request held for a person's approval: what is held, how often, and what can release it.
//!
//! A protected change happens only when a person allowed that exact request while it was
//! still waiting: never on expiry, never twice, never because the same change was asked again.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use totem_core::{
    BusAction, CoreError, CriticalRule, DeliveryClass, Event, EventBus, EventKind, Grant,
    GrantApprovalPayload, GrantAskPayload, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, Route, RouteFilter, SafetyClass, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Subscription, ThingId,
};

const LOCK: &str = "/home/front-door";
/// Bounds every wait so a broken build fails instead of hanging; never asserted on.
const WAIT: Duration = Duration::from_secs(10);

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn lock_schema() -> SchemaName {
    SchemaName::parse("lock@1").unwrap()
}

struct Home {
    bus: Arc<EventBus>,
    lock: ThingId,
    member: PrincipalId,
    asks: Subscription,
    device: Subscription,
}

/// A bus with a lock, its integration listening for requests, and a family member who must ask.
fn home() -> Home {
    let bus = EventBus::new("approvals-held-once");
    bus.schemas()
        .register(Schema::new(lock_schema(), json!({})).with_safety(SafetyClass::Critical))
        .unwrap();
    let lock = bus
        .paths()
        .register(Path::new(LOCK).unwrap(), vec![lock_schema()], vec![lock_schema()])
        .unwrap();
    bus.grants().set_policy_active(true);
    let grants = bus.grants();
    let root = PrincipalId::root();
    grants.register_principal(root.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    let member = principal("/principals/member");
    grants.register_principal(member.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    let integration = principal("/adapters/locks");
    grants.register_principal(integration.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    for (who, actions) in [
        (&root, vec![BusAction::Receive, BusAction::Approve, BusAction::Request]),
        (&member, vec![BusAction::Request, BusAction::Receive]),
        (&integration, vec![BusAction::Receive, BusAction::Emit]),
    ] {
        for action in actions {
            grants
                .add_grant(Grant::new(
                    who.clone(),
                    action,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ))
                .unwrap();
        }
    }
    grants.set_critical_rule(root.clone(), CriticalRule::Owner);
    grants.set_critical_rule(member.clone(), CriticalRule::AskFirst);
    let asks = bus.subscribe(Route::observer(
        root,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let device = bus.subscribe(Route::new(
        integration,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::ExactPath(Path::new(LOCK).unwrap()), SchemaPattern::Exact(lock_schema())),
        DeliveryClass::Latest { capacity: 16 },
    ));
    Home { bus, lock, member, asks, device }
}

fn unlock(home: &Home, deadline_ms: u64) -> Event {
    Event::request(
        home.lock,
        Path::new(LOCK).unwrap(),
        lock_schema(),
        json!({ "locked": false }),
        deadline_ms,
        home.member.clone(),
        Origin::Human,
    )
}

/// Sends the member's unlock in the background and returns it with the approval it raised.
async fn ask(home: &Home, deadline_ms: u64) -> (tokio::task::JoinHandle<Result<Event, CoreError>>, GrantAskPayload) {
    let bus = Arc::clone(&home.bus);
    let request = unlock(home, deadline_ms);
    let sent = tokio::spawn(async move { bus.request(request).await });
    let raised = tokio::time::timeout(WAIT, home.asks.recv()).await.expect("an approval is asked").expect("bus");
    (sent, serde_json::from_value(raised.event.payload).expect("an approval request"))
}

fn answer(ask: &GrantAskPayload, approved: bool) -> GrantApprovalPayload {
    GrantApprovalPayload {
        approval_id: ask.approval_id,
        correlation_id: ask.correlation_id,
        payload_hash: ask.payload_hash.clone(),
        expires_at: ask.expires_at,
        approved,
        reason: None,
    }
}

/// Every request the lock's integration was handed so far.
fn handed_to_device(home: &Home) -> Vec<Value> {
    let mut seen = Vec::new();
    while let Some(delivery) = home.device.try_recv() {
        if matches!(delivery.event.kind, EventKind::Request { .. }) {
            seen.push(delivery.event.payload.clone());
        }
    }
    seen
}

#[tokio::test]
async fn a_held_request_shows_exactly_what_it_would_change() {
    let home = home();
    let (_sent, ask) = ask(&home, 60_000).await;
    assert_eq!(home.bus.pending_ask_payload(ask.approval_id), Some(json!({ "locked": false })));
}

#[tokio::test]
async fn the_same_change_asked_again_while_it_waits_is_not_a_second_approval() {
    let home = home();
    let (_first, ask) = ask(&home, 60_000).await;
    let again = tokio::time::timeout(WAIT, home.bus.request(unlock(&home, 60_000)))
        .await
        .expect("the second ask is answered at once")
        .expect("bus");
    assert!(matches!(again.kind, EventKind::Rejection { .. }), "{again:?}");
    assert_eq!(home.bus.pending_ask_count(), 1);
    assert!(home.bus.pending_ask(ask.approval_id).is_some(), "the first one still waits");
    assert!(handed_to_device(&home).is_empty());
}

#[tokio::test]
async fn allowed_once_it_happens_once_and_a_second_allow_does_nothing() {
    let home = home();
    let (sent, ask) = ask(&home, 60_000).await;
    home.bus.submit_approval(&PrincipalId::root(), answer(&ask, true)).expect("allowed");
    let delivered = tokio::time::timeout(WAIT, home.device.recv()).await.expect("the device hears it").expect("bus");
    let request = delivered.event.clone();
    home.bus
        .emit(Event::response_to(&request, lock_schema(), json!({ "locked": false }), principal("/adapters/locks"), Origin::Adapter))
        .expect("answered");
    assert!(sent.await.expect("task").is_ok());
    assert!(home.bus.submit_approval(&PrincipalId::root(), answer(&ask, true)).is_err());
    assert!(handed_to_device(&home).is_empty(), "a second allow sent it again");
}

#[tokio::test]
async fn denied_it_never_happens() {
    let home = home();
    let (sent, ask) = ask(&home, 60_000).await;
    home.bus.submit_approval(&PrincipalId::root(), answer(&ask, false)).expect("denied");
    let outcome = sent.await.expect("task").expect("bus");
    assert!(matches!(outcome.kind, EventKind::Rejection { .. }));
    assert!(handed_to_device(&home).is_empty());
}

#[tokio::test]
async fn expired_it_never_happens_even_when_allowed_afterwards() {
    let home = home();
    let (sent, ask) = ask(&home, 50).await;
    let outcome = sent.await.expect("task").expect("bus");
    assert!(matches!(outcome.kind, EventKind::Rejection { .. }), "{outcome:?}");
    assert!(home.bus.submit_approval(&PrincipalId::root(), answer(&ask, true)).is_err());
    assert!(home.bus.pending_ask_payload(ask.approval_id).is_none());
    assert!(handed_to_device(&home).is_empty());
}

#[tokio::test]
async fn the_answer_says_who_allowed_it() {
    let home = home();
    let answers = home.bus.subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::parse("grant.approved@1").unwrap()),
        ),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let (_sent, ask) = ask(&home, 60_000).await;
    home.bus.submit_approval(&PrincipalId::root(), answer(&ask, true)).expect("allowed");
    let audit = tokio::time::timeout(WAIT, answers.recv()).await.expect("recorded").expect("bus");
    assert_eq!(audit.event.payload["approval_id"], json!(ask.approval_id));
    assert_eq!(audit.event.payload["approved_by"], json!(PrincipalId::root()));
    assert_eq!(audit.event.payload["requested_by"], json!(home.member));
}
