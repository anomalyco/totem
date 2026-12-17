//! Who may act on protected devices (every `SafetyClass::Critical` schema: locks, garage doors,
//! covers, valves, the alarm).
//!
//! The host sets a [`CriticalRule`] per principal from its household role. These tests
//! pin what each rule does whatever the principal's grants say.

use std::sync::Arc;

use chrono::Utc;
use serde_json::json;
use wrath_core::{
    AskReason, BusAction, DenyReason, EventBus, Grant, GrantCheck, GrantDecision, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, CriticalRule,
    Provenance, SafetyClass, Schema, SchemaName, SchemaPattern, SubscriberClass, ThingId,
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

fn any() -> GrantTarget {
    GrantTarget::PathGlob(PathGlob::any())
}

/// A bus with one Critical alarm Thing mounted BEFORE the person's grants, so the
/// newly-mounted protection plays no part unless a test asks for it.
struct Home {
    bus: Arc<EventBus>,
    alarm: ThingId,
    control: SchemaName,
}

fn home() -> Home {
    let bus = EventBus::new("protected-devices");
    // The real alarm request schema: its family is `alarm.control`, not `alarm`, which is
    // exactly the name a role's family-pattern rule missed.
    let control = schema("alarm.control@1");
    bus.schemas()
        .register(Schema::new(control.clone(), json!({})).with_safety(SafetyClass::Critical))
        .unwrap();
    let alarm = bus
        .paths()
        .register(p("/security/panel"), vec![], vec![control.clone()])
        .unwrap();
    bus.grants().set_policy_active(true);
    // What a hub names as protected whatever the schema's safety class.
    bus.grants().set_protected_kinds([
        "lock", "cover", "blind", "door", "window", "garage_door", "valve", "irrigation", "alarm",
        "security_system",
    ]);
    Home { bus, alarm, control }
}

fn person(home: &Home, raw: &str, rule: Option<CriticalRule>) -> PrincipalId {
    let who = principal(raw);
    home.bus
        .grants()
        .register_principal(who.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Request, BusAction::Receive, BusAction::Approve] {
        home.bus
            .grants()
            .add_grant(grant(&who, action, any(), GrantEffect::Allow))
            .unwrap();
    }
    // The most specific grant there is: an Allow pinned to the alarm itself, as the hub's
    // restore writes for devices a person could already use before a restart.
    home.bus
        .grants()
        .add_grant(grant(
            &who,
            BusAction::Request,
            GrantTarget::Thing(home.alarm),
            GrantEffect::Allow,
        ))
        .unwrap();
    if let Some(rule) = rule {
        home.bus.grants().set_critical_rule(who.clone(), rule);
    }
    who
}

fn check<'a>(
    home: &'a Home,
    who: &'a PrincipalId,
    action: BusAction,
    mounted_at: Option<chrono::DateTime<Utc>>,
) -> GrantCheck<'a> {
    GrantCheck {
        principal: who,
        subscriber_class: SubscriberClass::Standard,
        action,
        thing_id: home.alarm,
        path: Box::leak(Box::new(p("/security/panel"))),
        schema: &home.control,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Critical,
        thing_mounted_at: mounted_at,
        provenance: Provenance::from_origin(Origin::Human),
        hop_count: 16,
        now: Utc::now(),
    }
}

fn mounted(home: &Home) -> Option<chrono::DateTime<Utc>> {
    home.bus.paths().mounted_at(home.alarm, &p("/security/panel"))
}

#[test]
fn a_person_who_must_ask_asks_for_every_protected_device_whatever_grant_wins() {
    let home = home();
    let member = person(&home, "/principals/member", Some(CriticalRule::AskFirst));
    let decision = home
        .bus
        .grants()
        .evaluate(&check(&home, &member, BusAction::Request, mounted(&home)));
    assert!(
        matches!(
            decision,
            GrantDecision::Ask {
                reason: AskReason::CriticalAskFirst,
                ..
            }
        ),
        "a member's alarm request must wait for a person, got {decision:?}"
    );

    // With nobody to answer, the request is refused, never let through.
    home.bus.grants().set_policy_active(false);
    let decision = home
        .bus
        .grants()
        .evaluate(&check(&home, &member, BusAction::Request, mounted(&home)));
    assert_eq!(decision, GrantDecision::Deny(DenyReason::PolicyUnavailable));
}

#[test]
fn a_person_who_must_ask_never_answers_an_approval() {
    let home = home();
    let member = person(&home, "/principals/member", Some(CriticalRule::AskFirst));
    let decision = home
        .bus
        .grants()
        .evaluate(&check(&home, &member, BusAction::Approve, mounted(&home)));
    assert_eq!(decision, GrantDecision::Deny(DenyReason::NotAnApprover));
}

#[test]
fn a_never_rule_refuses_protected_devices_and_approvals_whatever_grant_wins() {
    let home = home();
    let guest = person(&home, "/principals/guest", Some(CriticalRule::Never));
    for action in [BusAction::Request, BusAction::Approve] {
        let decision = home
            .bus
            .grants()
            .evaluate(&check(&home, &guest, action, mounted(&home)));
        assert!(
            matches!(
                decision,
                GrantDecision::Deny(DenyReason::CriticalRefused | DenyReason::NotAnApprover)
            ),
            "{action:?}: {decision:?}"
        );
    }
    // Reading the device follows the grants: the rule is about acting on it.
    assert!(matches!(
        home.bus
            .grants()
            .evaluate(&check(&home, &guest, BusAction::Receive, mounted(&home))),
        GrantDecision::Allow { .. }
    ));
}

#[test]
fn the_owner_acts_on_reads_and_approves_a_protected_device_that_appeared_after_its_grants() {
    let home = home();
    let owner = person(&home, "/principals/owner-like", Some(CriticalRule::Owner));
    let plain = person(&home, "/principals/plain", None);
    // A device mounted after both people's grants.
    let later = Some(Utc::now() + chrono::Duration::seconds(5));
    for action in [BusAction::Request, BusAction::Receive, BusAction::Approve] {
        let mut req = check(&home, &owner, action, later);
        // Away from the pinned grant, so only the broad grants match.
        req.thing_id = ThingId::mint();
        let decision = home.bus.grants().evaluate(&req);
        assert!(
            matches!(decision, GrantDecision::Allow { .. }),
            "owner {action:?} on a new protected device: {decision:?}"
        );
        // Without the rule the protection still holds.
        let mut req = check(&home, &plain, action, later);
        req.thing_id = ThingId::mint();
        let decision = home.bus.grants().evaluate(&req);
        assert!(
            !matches!(decision, GrantDecision::Allow { .. }),
            "plain {action:?} on a new protected device: {decision:?}"
        );
    }
}

#[test]
fn a_standard_device_is_untouched_by_the_rules() {
    let home = home();
    let member = person(&home, "/principals/member", Some(CriticalRule::AskFirst));
    let guest = person(&home, "/principals/guest", Some(CriticalRule::Never));
    // An everyday device: its schema is Standard and names no protected kind.
    let switch = schema("switch@1");
    for who in [&member, &guest] {
        let mut req = check(&home, who, BusAction::Request, mounted(&home));
        req.schema = &switch;
        req.schema_safety = SafetyClass::Standard;
        assert!(matches!(
            home.bus.grants().evaluate(&req),
            GrantDecision::Allow { .. }
        ));
    }
}

/// A blind, a HomeKit door or an MQTT lock reports an everyday schema (`blind@1` is not
/// Critical), yet it is a cover, a door or a lock: the rules hold for every protected kind,
/// however an integration spells it, and leave everyday devices alone.
#[test]
fn the_rules_hold_for_every_protected_kind_whatever_its_safety_class() {
    let home = home();
    let member = person(&home, "/principals/member", Some(CriticalRule::AskFirst));
    let guest = person(&home, "/principals/guest", Some(CriticalRule::Never));
    let plain = person(&home, "/principals/plain", None);
    for raw in [
        "blind@1",
        "blind.request@1",
        "door@1",
        "window@1",
        "garage_door@1",
        "cover.command.request@1",
        "lock.command.request@1",
        "valve.request@1",
        "irrigation.control@1",
        "security_system@1",
        "alarm@1",
    ] {
        let name = schema(raw);
        let mut req = check(&home, &member, BusAction::Request, mounted(&home));
        req.schema = Box::leak(Box::new(name.clone()));
        req.schema_safety = SafetyClass::Standard;
        let decision = home.bus.grants().evaluate(&req);
        assert!(
            matches!(decision, GrantDecision::Ask { reason: AskReason::CriticalAskFirst, .. }),
            "a member's {raw} request must wait for a person, got {decision:?}"
        );
        req.principal = &guest;
        assert_eq!(
            home.bus.grants().evaluate(&req),
            GrantDecision::Deny(DenyReason::CriticalRefused),
            "a guest's {raw} request"
        );
        req.principal = &plain;
        assert!(
            matches!(home.bus.grants().evaluate(&req), GrantDecision::Allow { .. }),
            "a principal with no rule keeps its grants on {raw}"
        );
    }
    // Everyday devices, and names that merely start alike, are not protected.
    for raw in ["switch@1", "brightness@1", "doorbell.ring@1", "locksmith@1", "windows_update@1"] {
        let name = schema(raw);
        let mut req = check(&home, &member, BusAction::Request, mounted(&home));
        req.schema = Box::leak(Box::new(name.clone()));
        req.schema_safety = SafetyClass::Standard;
        assert!(
            matches!(home.bus.grants().evaluate(&req), GrantDecision::Allow { .. }),
            "{raw} is an everyday request"
        );
    }
}

#[test]
fn registered_agent_ceiling_survives_owner_rule_and_broad_grants() {
    let home = home();
    let who = person(&home, "/principals/agent", Some(CriticalRule::Owner));
    let grants = home.bus.grants();
    grants.register_principal(who.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    for action in [BusAction::Mount, BusAction::RegisterSchema, BusAction::Spawn,
                   BusAction::Approve, BusAction::Request] {
        grants.add_grant(grant(&who, action, any(), GrantEffect::Allow)).unwrap();
        assert!(matches!(grants.evaluate(&check(&home, &who, action, mounted(&home))),
            GrantDecision::Deny(_)), "{action:?}");
    }
}

#[tokio::test]
async fn critical_mount_cannot_be_downgraded_through_a_standard_alias() {
    use wrath_core::safety::{ActionGate, HazardClass, PolicyRefusal};
    let home = home();
    let who = person(&home, "/principals/agent", None);
    let bus = &home.bus;
    bus.grants().register_principal(who.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    let switch = schema("switch@1");
    bus.schemas().register(Schema::new(switch.clone(), json!({}))).unwrap();
    let alias = p("/home/comfort");
    bus.paths().mount_alias(home.alarm, alias.clone()).unwrap();
    for protected in [true, false] {
        bus.protect_load(home.alarm, protected).unwrap();
        let request = wrath_core::Event::request(home.alarm, alias.clone(), switch.clone(),
            json!({"on":false}), 1000, who.clone(), Origin::Human);
        let preview = bus.preview(request.clone()).unwrap();
        assert_eq!(preview.hazard, HazardClass::Critical);
        assert_eq!(preview.protected, protected);
        assert_eq!(preview.gate, ActionGate::Refuse { refusal: PolicyRefusal::CriticalTargetForbidden });
        assert!(matches!(bus.request(request).await.unwrap().kind, wrath_core::EventKind::Rejection { .. }));
        assert_eq!(bus.pending_ask_count(), 0);
    }
}

#[tokio::test]
async fn protected_critical_load_requires_the_hub_owner_even_for_an_adapter_with_allow() {
    use wrath_core::household::{grant_owner_access, PrincipalRole};
    use wrath_core::safety::{ActionGate, HazardClass};
    use wrath_core::{DeliveryClass, Event, GrantApprovalPayload, GrantAskPayload, Route, RouteFilter};

    let home = home();
    let bus = &home.bus;
    let actor = person(&home, "/adapters/control", None);
    bus.grants().register_principal(actor.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    let admin = person(&home, "/principals/admin", None);
    bus.grants().register_household(admin.clone(), PrincipalRole::Admin);
    grant_owner_access(bus.grants()).unwrap();
    let owner = PrincipalId::root();
    let asks = bus.subscribe(Route::observer(
        owner.clone(), SubscriberClass::Standard,
        RouteFilter::new(any(), SchemaPattern::Exact(SchemaName::grant_ask())),
        DeliveryClass::Reliable { capacity: 4 },
    ));
    let device = bus.subscribe(Route::new(
        owner.clone(), SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(home.alarm), SchemaPattern::Exact(home.control.clone())),
        DeliveryClass::Reliable { capacity: 4 },
    ));
    let request = Event::request(home.alarm, p("/security/panel"), home.control.clone(),
        json!({}), 30_000, actor, Origin::Adapter);
    assert_eq!(bus.preview(request.clone()).unwrap().gate, ActionGate::Allow);
    bus.protect_load(home.alarm, true).unwrap();
    let plan = bus.preview(request.clone()).unwrap();
    assert_eq!(plan.hazard, HazardClass::Critical);
    assert!(plan.protected);
    assert!(matches!(plan.gate, ActionGate::Ask { explicit: false, .. }));

    let mut waiting = std::pin::pin!(bus.request(request));
    let notice = tokio::select! {
        result = &mut waiting => panic!("expected an Ask: {result:?}"),
        raised = asks.recv() => raised.unwrap(),
    };
    let ask: GrantAskPayload = serde_json::from_value(notice.event.payload).unwrap();
    let answer = GrantApprovalPayload {
        approval_id: ask.approval_id,
        correlation_id: ask.correlation_id,
        payload_hash: ask.payload_hash,
        expires_at: ask.expires_at,
        approved: true,
        reason: None,
    };
    assert!(bus.submit_approval(&admin, answer.clone()).is_err());
    assert_eq!(bus.pending_ask_count(), 1);
    assert!(device.try_recv().is_none());
    bus.submit_approval(&owner, answer).unwrap();
    tokio::select! {
        result = &mut waiting => panic!("expected dispatch: {result:?}"),
        delivery = device.recv() => assert_eq!(delivery.unwrap().event.id, ask.request_event_id),
    }
}

#[test]
fn only_the_registered_exact_shutoff_may_preempt_an_unexpired_lease() {
    use wrath_core::safety::*;
    let home = home();
    let actor = person(&home, "/principals/safety", None);
    let command = home.bus.schemas().get(&home.control).unwrap();
    let grant = home.bus.grants().evaluate(&check(&home, &actor, BusAction::Request, mounted(&home)));
    let mut state = SafetyState::default();
    let press = wrath_core::Event::fact(home.alarm, p("/security/panel"), home.control.clone(),
        json!({}), actor.clone(), Origin::PhysicalControl);
    state.reported(&press, HazardClass::Critical, 100).unwrap();
    state.reported(&press, HazardClass::Normal, 120).unwrap();
    let mut change = wrath_core::Event::request(home.alarm, press.path.clone(), home.control.clone(),
        json!({"active":false}), 1000, actor.clone(), Origin::Adapter);
    let view = |state: &SafetyState, change: &wrath_core::Event, now_ms| state.plan_actuation(ActuationInputs {
        schema: &command, intrinsic: HazardClass::Normal, grant: &grant, kind: PrincipalKind::Adapter,
        rule: None, policy_active: true, now_ms, budget: Ok(None), expected: None,
    }, change);
    let blocked = ActionGate::Refuse { refusal: PolicyRefusal::BlockedByOverride };
    assert_eq!(view(&state, &change, OVERRIDE_MS+119).gate, blocked);
    assert_eq!(view(&state, &change, OVERRIDE_MS+120).gate, ActionGate::Allow);
    state.set_emergency(Some(EmergencyShutoff { principal: actor, thing_id: home.alarm,
        schema: home.control.clone(), payload: change.payload.clone() }));
    assert_eq!(view(&state, &change, 121).gate, ActionGate::Allow);
    change.payload = json!({"active":false,"priority":"emergency"});
    assert_eq!(view(&state, &change, 121).gate, blocked);

    // A Critical observation cannot mask the protected-load taint check.
    state.protect(home.alarm, true).unwrap();
    change.inherit_taint(&Provenance::from_origin(Origin::ExternalUntrusted));
    assert_eq!(
        view(&state, &change, OVERRIDE_MS + 120).gate,
        ActionGate::Refuse { refusal: PolicyRefusal::TaintedCausalChain }
    );
}
