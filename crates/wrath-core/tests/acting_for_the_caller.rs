//! A part of the hub that changes a device because someone asked it to sends that change as
//! the one who asked (decision 0008), never with its own access.
//!
//! - The change is decided as the caller's own: their grants, rule for Critical Things, rate
//!   limits and mark. A guest gains nothing by asking the routines engine.
//! - The deputy's own grants still bound it: the caller gains nothing the deputy may not do.
//! - Only a part the host names may do it, and only for a request it was handed to answer.

use std::sync::Arc;

use serde_json::json;
use wrath_core::{
    BusAction, CoreError, CriticalRule, DeliveryClass, Event, EventBus, EventKind, Grant,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, RejectionReason,
    Route, RouteFilter, SafetyClass, Schema, SchemaName, SchemaPattern, SubscriberClass,
    Subscription, ThingId,
};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn glob(raw: &str) -> GrantTarget {
    GrantTarget::PathGlob(PathGlob::new(raw).unwrap())
}

fn grant(bus: &EventBus, who: &PrincipalId, action: BusAction, target: GrantTarget, schema: SchemaPattern) {
    bus.grants()
        .add_grant(Grant::new(who.clone(), action, target, schema, GrantEffect::Allow, PrincipalId::root()))
        .unwrap();
}

struct Hub {
    bus: Arc<EventBus>,
    engine: PrincipalId,
    guest: PrincipalId,
    assistant: PrincipalId,
    ask: SchemaName,
    things: Vec<(ThingId, Path, SchemaName)>,
    engine_sub: Subscription,
    /// Every request a device was handed: (path, emitter, marked as an assistant's).
    heard: tokio::sync::mpsc::UnboundedReceiver<(String, String, bool)>,
}

/// A hub with a routines engine at `/adapters/flow`, a lamp and a heater it may change, a tap
/// in the garden it may not, a guest who may switch lamps and taps but not heaters, and an
/// assistant who may switch lamps.
fn hub() -> Hub {
    let bus = EventBus::new("acting-for-the-caller");
    let engine = principal("/adapters/flow");
    let devices = principal("/adapters/devices");
    let guest = principal("/principals/guest");
    let assistant = principal("/principals/assistant");
    let grants = bus.grants();
    grants.register_principal(engine.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    grants.register_principal(devices.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    grants.register_principal(guest.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    grants.register_principal(assistant.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    grants.set_critical_rule(guest.clone(), CriticalRule::Never);

    let register = |raw: &str, retained: bool, safety: SafetyClass| {
        let name = SchemaName::parse(raw).unwrap();
        bus.schemas()
            .register(Schema::new(name.clone(), json!({})).with_retained(retained).with_safety(safety))
            .unwrap();
        name
    };
    let ask = register("ask.engine@1", false, SafetyClass::Standard);
    let switch = register("switch@1", true, SafetyClass::Standard);
    let heat = register("heater@1", true, SafetyClass::Standard);
    let valve = register("valve@1", true, SafetyClass::Critical);
    let answer = register("device.answer@1", false, SafetyClass::Standard);

    bus.paths().register(p("/adapters/flow"), vec![], vec![ask.clone()]).unwrap();
    let mut things = Vec::new();
    for (raw, name) in [
        ("/home/lamp", &switch),
        ("/home/heater", &heat),
        ("/home/valve", &valve),
        ("/garden/tap", &switch),
    ] {
        let thing = bus.paths().register(p(raw), vec![name.clone()], vec![name.clone()]).unwrap();
        things.push((thing, p(raw), name.clone()));
    }

    let any = GrantTarget::PathGlob(PathGlob::any());
    grant(&bus, &engine, BusAction::Receive, any.clone(), SchemaPattern::Any);
    grant(&bus, &engine, BusAction::Emit, GrantTarget::ExactPath(p("/adapters/flow")), SchemaPattern::Any);
    grant(&bus, &engine, BusAction::Request, glob("/home/**"), SchemaPattern::Any);
    grant(&bus, &devices, BusAction::Receive, any.clone(), SchemaPattern::Any);
    grant(&bus, &devices, BusAction::Emit, any.clone(), SchemaPattern::Any);
    for who in [&guest, &assistant] {
        grant(&bus, who, BusAction::Receive, any.clone(), SchemaPattern::Any);
        grant(&bus, who, BusAction::Request, GrantTarget::ExactPath(p("/adapters/flow")), SchemaPattern::Exact(ask.clone()));
    }
    grant(&bus, &guest, BusAction::Request, any.clone(), SchemaPattern::Family("switch".into()));
    grant(&bus, &guest, BusAction::Request, any.clone(), SchemaPattern::Family("valve".into()));
    grant(&bus, &assistant, BusAction::Request, glob("/home/**"), SchemaPattern::Family("switch".into()));

    let engine_sub = bus.subscribe(Route::new(
        engine.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::ExactPath(p("/adapters/flow")), SchemaPattern::Exact(ask.clone())).with_retained(false),
        DeliveryClass::Reliable { capacity: 16 },
    ));
    let (heard_tx, heard) = tokio::sync::mpsc::unbounded_channel();
    for (thing, _, name) in &things {
        let sub = bus.subscribe(Route::new(
            devices.clone(),
            SubscriberClass::Standard,
            RouteFilter::new(GrantTarget::Thing(*thing), SchemaPattern::Exact(name.clone())).with_retained(false),
            DeliveryClass::Reliable { capacity: 16 },
        ));
        let bus = Arc::clone(&bus);
        let devices = devices.clone();
        let answer = answer.clone();
        let heard_tx = heard_tx.clone();
        tokio::spawn(async move {
            while let Some(delivery) = sub.recv().await {
                let request = delivery.event;
                if matches!(request.kind, EventKind::Request { .. }) {
                    let _ = heard_tx.send((
                        request.path.as_str().to_string(),
                        request.emitter.as_str().to_string(),
                        request.provenance().llm_derived,
                    ));
                    let _ = bus.emit(Event::response_to(&request, answer.clone(), json!({}), devices.clone(), Origin::Adapter));
                }
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        });
    }
    Hub { bus, engine, guest, assistant, ask, things, engine_sub, heard }
}

impl Hub {
    fn thing(&self, raw: &str) -> &(ThingId, Path, SchemaName) {
        self.things.iter().find(|(_, path, _)| path.as_str() == raw).unwrap()
    }

    /// `who` asks the engine something; returns the request as the engine was handed it and
    /// the task waiting for the engine's answer.
    async fn ask_engine(&self, who: &PrincipalId) -> (Event, tokio::task::JoinHandle<Result<Event, CoreError>>) {
        let thing = self.bus.paths().resolve(&p("/adapters/flow")).unwrap();
        let request = Event::request(thing, p("/adapters/flow"), self.ask.clone(), json!({}), 5_000, who.clone(), Origin::Human);
        let bus = Arc::clone(&self.bus);
        let waiting = tokio::spawn(async move { bus.request(request).await });
        let handed = self.engine_sub.recv().await.expect("the engine is handed the request").event;
        (handed, waiting)
    }

    /// The engine's change of `raw`, following from `asked`.
    fn change(&self, asked: &Event, raw: &str) -> Event {
        let (thing, path, name) = self.thing(raw).clone();
        Event::derived_from(
            asked,
            thing,
            path,
            name,
            json!({ "on": true }),
            EventKind::Request { correlation_id: wrath_core::CorrelationId::mint(), deadline_ms: 2_000 },
            self.engine.clone(),
            Origin::Adapter,
        )
    }

    fn heard_now(&mut self) -> Vec<(String, String, bool)> {
        let mut heard = Vec::new();
        while let Ok(one) = self.heard.try_recv() {
            heard.push(one);
        }
        heard
    }
}

fn refused(answer: &Event) -> bool {
    matches!(answer.kind, EventKind::Rejection { reason: RejectionReason::Denied { .. }, .. })
}

#[tokio::test]
async fn the_engine_changes_a_device_as_the_guest_who_asked_and_never_with_its_own_access() {
    let mut hub = hub();
    hub.bus.grants().allow_acting_for_callers(hub.engine.clone());
    let guest = hub.guest.clone();
    let (asked, _waiting) = hub.ask_engine(&guest).await;

    // The lamp: the guest may switch it, so it hears the change from the guest.
    let answer = hub.bus.request_for_caller(hub.change(&asked, "/home/lamp")).await.unwrap();
    assert!(matches!(answer.kind, EventKind::Response { .. }), "{answer:?}");
    assert_eq!(hub.heard_now(), vec![("/home/lamp".to_string(), guest.as_str().to_string(), false)]);

    // The heater: the engine may change it, the guest may not. Refused, nothing heard.
    let answer = hub.bus.request_for_caller(hub.change(&asked, "/home/heater")).await.unwrap();
    assert!(refused(&answer), "a guest's change of the heater went through the engine: {answer:?}");
    // The valve: the guest's grants allow it, its rule for protected devices does not.
    let answer = hub.bus.request_for_caller(hub.change(&asked, "/home/valve")).await.unwrap();
    assert!(refused(&answer), "a guest opened the valve through the engine: {answer:?}");
    // The garden tap: the guest may switch it, the engine may not. Refused: the engine's own
    // access bounds what it does for anyone.
    let answer = hub.bus.request_for_caller(hub.change(&asked, "/garden/tap")).await.unwrap();
    assert!(refused(&answer), "the engine reached past its own access for a guest: {answer:?}");
    assert!(hub.heard_now().is_empty());

    // As itself the engine could have changed the heater: that is the shape refused above.
    let answer = hub.bus.request(hub.change(&asked, "/home/heater")).await.unwrap();
    assert!(matches!(answer.kind, EventKind::Response { .. }), "{answer:?}");
}

#[tokio::test]
async fn an_assistants_change_through_the_engine_is_the_assistants_and_stays_marked() {
    let mut hub = hub();
    hub.bus.grants().allow_acting_for_callers(hub.engine.clone());
    let assistant = hub.assistant.clone();
    let (asked, _waiting) = hub.ask_engine(&assistant).await;
    let answer = hub.bus.request_for_caller(hub.change(&asked, "/home/lamp")).await.unwrap();
    assert!(matches!(answer.kind, EventKind::Response { .. }), "{answer:?}");
    assert_eq!(hub.heard_now(), vec![("/home/lamp".to_string(), assistant.as_str().to_string(), true)]);
}

#[tokio::test]
async fn only_a_part_the_host_named_acts_for_a_caller_and_only_for_a_request_it_was_handed() {
    let mut hub = hub();
    let guest = hub.guest.clone();
    let (asked, _waiting) = hub.ask_engine(&guest).await;

    // Not named by the host: refused before anything is sent.
    let err = hub.bus.request_for_caller(hub.change(&asked, "/home/lamp")).await.unwrap_err();
    assert!(matches!(err, CoreError::Denied(_)), "{err:?}");

    hub.bus.grants().allow_acting_for_callers(hub.engine.clone());
    // A change that follows from nothing.
    let mut rootless = hub.change(&asked, "/home/lamp");
    rootless.causality = wrath_core::Causality::root();
    let err = hub.bus.request_for_caller(rootless).await.unwrap_err();
    assert!(matches!(err, CoreError::Denied(_)), "{err:?}");

    // A change that follows from a request the engine was not handed: the guest's own
    // request to the lamp, which the lamp's integration answered.
    let (thing, path, name) = hub.thing("/home/lamp").clone();
    let direct = Event::request(thing, path, name, json!({ "on": true }), 2_000, guest.clone(), Origin::Human);
    let direct_id = direct.id;
    let answer = hub.bus.request(direct).await.unwrap();
    assert!(matches!(answer.kind, EventKind::Response { .. }), "{answer:?}");
    hub.heard_now();
    let mut borrowed = hub.change(&asked, "/home/lamp");
    borrowed.causality.caused_by = Some(direct_id);
    let err = hub.bus.request_for_caller(borrowed).await.unwrap_err();
    assert!(matches!(err, CoreError::Denied(_)), "{err:?}");
    assert!(hub.heard_now().is_empty(), "a refused change reached the lamp");
}

/// The pure core decides the same way: `KernelInput::RequestForCaller` sends the deputy's
/// request as the one who asked, bounded by both, and refuses a deputy the host did not name.
#[test]
fn the_pure_core_sends_a_deputys_request_as_the_one_who_asked() {
    use chrono::{TimeZone, Utc};
    use wrath_core::kernel::{step, KernelEffect, KernelInput, KernelState};
    use wrath_core::{CorrelationId, EventId, RouteId, RouteRole};
    use uuid::Uuid;

    let t = |s: i64| Utc.timestamp_opt(1_800_000_000 + s, 0).unwrap();
    let engine = principal("/adapters/flow");
    let devices = principal("/adapters/devices");
    let guest = principal("/principals/guest");
    let mut state = KernelState::new("acting-for-the-caller-pure", 7, t(0));
    let any = GrantTarget::PathGlob(PathGlob::any());
    let mut n = 0u128;
    let mut allow = |who: &PrincipalId, action: BusAction, target: GrantTarget, schema: SchemaPattern| {
        n += 1;
        let mut grant = Grant::new(who.clone(), action, target, schema, GrantEffect::Allow, PrincipalId::root());
        grant.id = Uuid::from_u128(n);
        KernelInput::AddGrant { grant }
    };
    let mut inputs = vec![
        KernelInput::RegisterPrincipal { principal: engine.clone(), kind: PrincipalKind::Adapter, subscriber_class: SubscriberClass::Standard },
        KernelInput::RegisterPrincipal { principal: devices.clone(), kind: PrincipalKind::Adapter, subscriber_class: SubscriberClass::Standard },
        KernelInput::RegisterPrincipal { principal: guest.clone(), kind: PrincipalKind::Human, subscriber_class: SubscriberClass::Standard },
        allow(&PrincipalId::root(), BusAction::RegisterSchema, any.clone(), SchemaPattern::Any),
    ];
    for name in ["ask.engine@1", "switch@1", "heater@1"] {
        inputs.push(KernelInput::RegisterSchema {
            principal: PrincipalId::root(),
            schema: Schema::new(SchemaName::parse(name).unwrap(), json!({})),
        });
    }
    inputs.extend([
        allow(&engine, BusAction::Receive, any.clone(), SchemaPattern::Any),
        allow(&engine, BusAction::Request, glob("/home/**"), SchemaPattern::Any),
        allow(&devices, BusAction::Receive, any.clone(), SchemaPattern::Any),
        allow(&guest, BusAction::Receive, any.clone(), SchemaPattern::Any),
        allow(&guest, BusAction::Request, any.clone(), SchemaPattern::Exact(SchemaName::parse("ask.engine@1").unwrap())),
        allow(&guest, BusAction::Request, any.clone(), SchemaPattern::Family("switch".into())),
    ]);
    for (raw, owner, accepted) in [
        ("/adapters/flow", &engine, "ask.engine@1"),
        ("/home/lamp", &devices, "switch@1"),
        ("/home/heater", &devices, "heater@1"),
    ] {
        inputs.push(KernelInput::MountThing {
            path: p(raw),
            schemas_emitted: vec![],
            schemas_accepted: vec![SchemaName::parse(accepted).unwrap()],
            owner: Some(owner.clone()),
        });
    }
    for (id, who, target) in [(1u128, &engine, "/adapters/flow"), (2, &devices, "/home/**")] {
        inputs.push(KernelInput::Subscribe {
            route: Route {
                id: RouteId(Uuid::from_u128(0xBEEF + id)),
                subscriber: who.clone(),
                subscriber_class: SubscriberClass::Standard,
                filter: RouteFilter::new(glob(target), SchemaPattern::Any),
                delivery: DeliveryClass::Latest { capacity: 16 },
                role: RouteRole::Handler,
            },
        });
    }
    for input in inputs {
        step(&mut state, input, t(0)).expect("bootstrap");
    }
    let thing = |raw: &str| state.paths().resolve(&p(raw)).unwrap();
    let (engine_thing, lamp, heater) = (thing("/adapters/flow"), thing("/home/lamp"), thing("/home/heater"));

    let mut asked = Event::request(engine_thing, p("/adapters/flow"), SchemaName::parse("ask.engine@1").unwrap(), json!({}), 5_000, guest.clone(), Origin::Human);
    asked.id = EventId(Uuid::from_u128(0xA5));
    step(&mut state, KernelInput::Request { event: asked.clone() }, t(1)).expect("the guest asks the engine");

    let change = |thing: ThingId, raw: &str, schema: &str, n: u128| {
        let mut event = Event::derived_from(
            &asked,
            thing,
            p(raw),
            SchemaName::parse(schema).unwrap(),
            json!({ "on": true }),
            EventKind::Request { correlation_id: CorrelationId(Uuid::from_u128(0xC0 + n)), deadline_ms: 2_000 },
            engine.clone(),
            Origin::Adapter,
        );
        event.id = EventId(Uuid::from_u128(0xE0 + n));
        event
    };
    let delivered_by = |effects: &[KernelEffect]| -> Vec<String> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                KernelEffect::DeliverEvent { event, .. }
                    if event.path.as_str().starts_with("/home/") && matches!(event.kind, EventKind::Request { .. }) =>
                {
                    Some(event.emitter.as_str().to_string())
                }
                _ => None,
            })
            .collect()
    };

    // Not named by the host: refused, and nothing changed.
    let err = step(&mut state, KernelInput::RequestForCaller { actor: engine.clone(), event: change(lamp, "/home/lamp", "switch@1", 1) }, t(2));
    assert!(matches!(err, Err(CoreError::Denied(_))), "{err:?}");

    step(&mut state, KernelInput::AllowActingForCallers { principal: engine.clone() }, t(2)).unwrap();
    let effects = step(&mut state, KernelInput::RequestForCaller { actor: engine.clone(), event: change(lamp, "/home/lamp", "switch@1", 2) }, t(3)).unwrap();
    assert_eq!(delivered_by(&effects), vec![guest.as_str().to_string()], "{effects:?}");

    // The heater: the engine may, the guest may not. Nothing is delivered.
    let effects = step(&mut state, KernelInput::RequestForCaller { actor: engine.clone(), event: change(heater, "/home/heater", "heater@1", 3) }, t(4)).unwrap();
    assert!(delivered_by(&effects).is_empty(), "{effects:?}");
}

#[tokio::test]
async fn protected_scene_member_never_borrows_the_engines_authority() {
    let mut hub = hub();
    hub.bus.grants().allow_acting_for_callers(hub.engine.clone());
    hub.bus.grants().set_policy_active(true);
    let (asked, _waiting) = hub.ask_engine(&hub.assistant).await;
    let change = hub.change(&asked, "/home/lamp");
    hub.bus.protect_load(change.thing_id, true).unwrap();
    assert!(refused(&hub.bus.request_for_caller(change).await.unwrap()));
    assert_eq!(hub.bus.pending_ask_count(), 0);
    assert!(hub.heard_now().is_empty());
}
