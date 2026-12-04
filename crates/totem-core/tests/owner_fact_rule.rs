//! Invariant 1 — the owner-fact rule (finding H3 of the 2026-12-02 security review of relay
//! commit 2fb8b05).
//!
//! Household roles used to carry a broad `Emit` grant, so a Kid or a Member could emit a `Fact`
//! on an adapter-owned Thing (`lock@1 {locked:true}`, `motion@1`) and replace the retained state
//! the whole household reads, stamped as if a human had observed it.
//!
//! The rule now enforced by `kernel::decide_emit`: when the Thing declares an owner, a `Fact` on
//! it may only come from that owner — checked BEFORE grant evaluation, so no `Emit` grant,
//! however broad, lets a non-owner forge it. Everything else is unchanged:
//!
//! - a non-owner may still `Request` against an owned Thing (request routing + grants decide),
//! - a `Response` is still governed by the H2 response binding,
//! - a `Fact` on an UNOWNED Thing still relies on the `Emit` grant alone.
//!
//! Both worlds are covered: the pure functional core (`kernel::step`) and the imperative shell
//! (`EventBus`), which must reach the same decision.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::json;
use tokio::sync::{oneshot, watch};
use totem_core::kernel::{step, KernelEffect, KernelInput, KernelState};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, Causality, CoreError, CorrelationId,
    DeliveryClass, Event, EventBus, EventId, EventKind, Grant, GrantConstraints, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Provenance, Route, RouteFilter,
    RouteId, RouteRole, Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor, ThingId,
};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------

const SEED: u128 = 0x0BAD_C0DE_0F0F_0000_1111_2222_3333_4444;

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().unwrap()
}

fn at(seconds: i64) -> DateTime<Utc> {
    t0() + Duration::seconds(seconds)
}

fn path(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// An `Allow` grant with fully explicit identity and time, so the pure core stays deterministic.
fn allow(who: &PrincipalId, action: BusAction, target: GrantTarget, n: u128) -> Grant {
    Grant {
        id: uuid(0x0000_C0FF_EE00_0000 + n),
        principal: who.clone(),
        action,
        target,
        schema: SchemaPattern::Any,
        effect: GrantEffect::Allow,
        constraints: GrantConstraints::default(),
        created_at: at(-3600),
        follow_new: true,
        issued_by: PrincipalId::root(),
        parent_grant_id: None,
    }
}

/// Builds an event with explicit identity, time and causality — no ambient input.
fn event(
    n: u128,
    thing: ThingId,
    at_path: &Path,
    schema_name: &SchemaName,
    payload: serde_json::Value,
    emitter: &PrincipalId,
    kind: EventKind,
) -> Event {
    Event {
        id: EventId(uuid(n)),
        thing_id: thing,
        path: at_path.clone(),
        schema: schema_name.clone(),
        timestamp: at(0) + Duration::milliseconds(n as i64),
        payload,
        kind,
        causality: Causality {
            trace_id: uuid(0x0000_ACE0_0000 + n),
            caused_by: None,
            hop_count: 16,
            visited_buses: Vec::new(),
        },
        provenance: Provenance::from_origin(Origin::Human),
        emitter: emitter.clone(),
        idempotency_key: None,
    }
}

fn fact(
    n: u128,
    thing: ThingId,
    at_path: &Path,
    schema_name: &SchemaName,
    payload: serde_json::Value,
    emitter: &PrincipalId,
) -> Event {
    event(n, thing, at_path, schema_name, payload, emitter, EventKind::Fact)
}

const DOOR_PATH: &str = "/home/front-door";
const MOTION_PATH: &str = "/home/hall-motion";
const DERIVED_PATH: &str = "/home/derived-estimate";

/// The pure-core cast: an owning adapter plus two household humans.
struct PureWorld {
    state: KernelState,
    owner: PrincipalId,
    kid: PrincipalId,
    member: PrincipalId,
    door: ThingId,
    motion: ThingId,
    derived: ThingId,
}

fn pure_world() -> PureWorld {
    let root = PrincipalId::root();
    let owner = principal("/adapters/zwave");
    let kid = principal("/principals/kid");
    let member = principal("/principals/member");

    let mut state = KernelState::new("owner-fact-pure", SEED, t0());
    let any = GrantTarget::PathGlob(PathGlob::any());
    let now = at(0);

    let mut inputs = vec![
        KernelInput::RegisterPrincipal {
            principal: owner.clone(),
            kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
        },
        KernelInput::RegisterPrincipal {
            principal: kid.clone(),
            kind: PrincipalKind::Human,
            subscriber_class: SubscriberClass::Standard,
        },
        KernelInput::RegisterPrincipal {
            principal: member.clone(),
            kind: PrincipalKind::Human,
            subscriber_class: SubscriberClass::Standard,
        },
        KernelInput::SetPolicyActive { active: true },
        KernelInput::AddGrant {
            grant: allow(&root, BusAction::RegisterSchema, any.clone(), 0),
        },
        KernelInput::RegisterSchema {
            principal: root.clone(),
            schema: Schema::new(schema("lock@1"), json!({})).with_retained(true),
        },
        KernelInput::RegisterSchema {
            principal: root.clone(),
            schema: Schema::new(schema("motion@1"), json!({})).with_retained(true),
        },
        KernelInput::RegisterSchema {
            principal: root.clone(),
            schema: Schema::new(schema("lock.set@1"), json!({})),
        },
        KernelInput::RegisterSchema {
            principal: root.clone(),
            schema: Schema::new(schema("lock.ack@1"), json!({})),
        },
    ];

    // The owner adapter emits and receives on its own Things.
    for (n, action) in [
        (1, BusAction::Emit),
        (2, BusAction::Receive),
        (3, BusAction::Request),
    ] {
        inputs.push(KernelInput::AddGrant {
            grant: allow(&owner, action, any.clone(), n),
        });
    }
    // The H3 exploit precondition: household roles hold a BROAD Emit grant on /**.
    for (who, base) in [(&kid, 10u128), (&member, 20u128)] {
        for (offset, action) in [
            (0, BusAction::Emit),
            (1, BusAction::Request),
            (2, BusAction::Receive),
        ] {
            inputs.push(KernelInput::AddGrant {
                grant: allow(who, action, any.clone(), base + offset),
            });
        }
    }

    // Two Things the adapter owns, and one unowned Thing.
    inputs.push(KernelInput::MountThing {
        path: path(DOOR_PATH),
        schemas_emitted: vec![schema("lock@1")],
        schemas_accepted: vec![schema("lock.set@1")],
        owner: Some(owner.clone()),
    });
    inputs.push(KernelInput::MountThing {
        path: path(MOTION_PATH),
        schemas_emitted: vec![schema("motion@1")],
        schemas_accepted: Vec::new(),
        owner: Some(owner.clone()),
    });
    inputs.push(KernelInput::MountThing {
        path: path(DERIVED_PATH),
        schemas_emitted: vec![schema("motion@1")],
        schemas_accepted: Vec::new(),
        owner: None,
    });

    for input in inputs {
        step(&mut state, input, now).expect("bootstrap step");
    }

    let resolve = |raw: &str| {
        state
            .paths()
            .resolve(&path(raw))
            .expect("thing mounted by bootstrap")
    };
    PureWorld {
        door: resolve(DOOR_PATH),
        motion: resolve(MOTION_PATH),
        derived: resolve(DERIVED_PATH),
        state,
        owner,
        kid,
        member,
    }
}

fn handler_route(n: u128, subscriber: &PrincipalId, target: GrantTarget) -> Route {
    Route {
        id: RouteId(uuid(0x0000_BEEF_0000 + n)),
        subscriber: subscriber.clone(),
        subscriber_class: SubscriberClass::Standard,
        filter: RouteFilter::new(target, SchemaPattern::Any),
        delivery: DeliveryClass::Latest { capacity: 64 },
        role: RouteRole::Handler,
    }
}

// ---------------------------------------------------------------------------
// Pure functional core.
// ---------------------------------------------------------------------------

#[test]
fn pure_non_owner_fact_on_an_owned_thing_is_denied_and_retained_state_is_untouched() {
    let mut w = pure_world();
    let lock = schema("lock@1");
    let motion = schema("motion@1");

    // The owning adapter publishes the authentic retained value.
    step(
        &mut w.state,
        KernelInput::Emit {
            event: fact(
                1,
                w.door,
                &path(DOOR_PATH),
                &lock,
                json!({ "locked": true }),
                &w.owner,
            ),
        },
        at(1),
    )
    .expect("the owner may always emit facts on its own Thing");
    assert_eq!(
        w.state.retained_event(w.door, &lock).unwrap().payload["locked"],
        true
    );

    // H3 exploit: a Kid holding a broad Emit grant on /** forges the front door's state.
    let before = w.state.clone();
    let err = step(
        &mut w.state,
        KernelInput::Emit {
            event: fact(
                2,
                w.door,
                &path(DOOR_PATH),
                &lock,
                json!({ "locked": false }),
                &w.kid,
            ),
        },
        at(2),
    )
    .expect_err("a non-owner fact on an owned Thing must be denied");
    assert!(
        matches!(err, CoreError::Denied(_)),
        "expected CoreError::Denied, got {err:?}"
    );
    assert!(
        err.to_string().contains("cannot emit facts on thing"),
        "the denial must name the owner-fact rule, got: {err}"
    );
    assert_eq!(
        w.state, before,
        "a denied non-owner fact must leave the whole core state untouched"
    );
    assert_eq!(
        w.state.retained_event(w.door, &lock).unwrap().payload["locked"],
        true,
        "retained state must still hold the owner's value"
    );

    // The same for a Member forging `motion@1` on the adapter-owned sensor: the Thing has no
    // retained value at all, and the forgery must not create one.
    let before = w.state.clone();
    let err = step(
        &mut w.state,
        KernelInput::Emit {
            event: fact(
                3,
                w.motion,
                &path(MOTION_PATH),
                &motion,
                json!({ "motion": true }),
                &w.member,
            ),
        },
        at(3),
    )
    .expect_err("a non-owner fact on an owned Thing must be denied");
    assert!(matches!(err, CoreError::Denied(_)), "got {err:?}");
    assert_eq!(w.state, before, "the denied fact must not touch any state");
    assert!(
        w.state.retained_event(w.motion, &motion).is_none(),
        "the denied fact must never reach the retained map"
    );
}

#[test]
fn pure_non_owner_response_and_request_on_an_owned_thing_are_denied() {
    let mut w = pure_world();
    let lock = schema("lock@1");

    // The owning adapter publishes the authentic retained value.
    step(
        &mut w.state,
        KernelInput::Emit {
            event: fact(
                1,
                w.door,
                &path(DOOR_PATH),
                &lock,
                json!({ "locked": true }),
                &w.owner,
            ),
        },
        at(1),
    )
    .expect("the owner may always emit facts on its own Thing");

    // H-1b: a non-owner holding `Emit /**` may not answer with a `Response` on an owned Thing,
    // not even with a `correlation_id` nobody is waiting on.
    let before = w.state.clone();
    let err = step(
        &mut w.state,
        KernelInput::Emit {
            event: event(
                2,
                w.door,
                &path(DOOR_PATH),
                &lock,
                json!({ "locked": false }),
                &w.kid,
                EventKind::Response {
                    correlation_id: CorrelationId(uuid(0xDEAD_BEEF_0001)),
                },
            ),
        },
        at(2),
    )
    .expect_err("an unsolicited Response from a non-owner on an owned Thing must be denied");
    assert!(matches!(err, CoreError::Denied(_)), "got {err:?}");
    assert!(
        err.to_string().contains("cannot emit a response on thing"),
        "the denial must name the owner-response rule, got: {err}"
    );
    assert_eq!(w.state, before, "the denied response must not touch any state");
    assert_eq!(
        w.state.retained_event(w.door, &lock).unwrap().payload["locked"],
        true,
        "retained state must still hold the owner's value"
    );

    // H-1a: a `Request` may never travel through the emit path at all, owner or not.
    let before = w.state.clone();
    let err = step(
        &mut w.state,
        KernelInput::Emit {
            event: event(
                3,
                w.door,
                &path(DOOR_PATH),
                &schema("lock.set@1"),
                json!({ "locked": false }),
                &w.kid,
                EventKind::Request {
                    correlation_id: CorrelationId(uuid(0xDEAD_BEEF_0002)),
                    deadline_ms: 5_000,
                },
            ),
        },
        at(3),
    )
    .expect_err("emit() must refuse an EventKind::Request");
    assert!(matches!(err, CoreError::Denied(_)), "got {err:?}");
    assert!(
        err.to_string().contains("request()"),
        "the denial must name the request path, got: {err}"
    );
    assert_eq!(w.state, before, "the denied request must not touch any state");
    assert_eq!(w.state.pending_request_count(), 0);

    // The owner's own Response on its own Thing is still accepted.
    step(
        &mut w.state,
        KernelInput::Emit {
            event: event(
                4,
                w.door,
                &path(DOOR_PATH),
                &schema("lock.ack@1"),
                json!({ "ok": true }),
                &w.owner,
                EventKind::Response {
                    correlation_id: CorrelationId(uuid(0xDEAD_BEEF_0003)),
                },
            ),
        },
        at(4),
    )
    .expect("the owner may answer on its own Thing");
}

#[test]
fn pure_owner_fact_on_an_owned_thing_succeeds() {
    let mut w = pure_world();
    let lock = schema("lock@1");
    let motion = schema("motion@1");

    step(
        &mut w.state,
        KernelInput::Emit {
            event: fact(
                1,
                w.door,
                &path(DOOR_PATH),
                &lock,
                json!({ "locked": true }),
                &w.owner,
            ),
        },
        at(1),
    )
    .expect("owner fact on the door");
    step(
        &mut w.state,
        KernelInput::Emit {
            event: fact(
                2,
                w.motion,
                &path(MOTION_PATH),
                &motion,
                json!({ "motion": true }),
                &w.owner,
            ),
        },
        at(2),
    )
    .expect("owner fact on the motion sensor");

    assert_eq!(
        w.state.retained_event(w.door, &lock).unwrap().payload["locked"],
        true
    );
    assert_eq!(
        w.state.retained_event(w.motion, &motion).unwrap().payload["motion"],
        true
    );
}

#[test]
fn pure_non_owner_request_to_an_owned_thing_still_reaches_the_owner_handler() {
    let mut w = pure_world();
    let lock_set = schema("lock.set@1");
    let lock_ack = schema("lock.ack@1");
    let correlation = CorrelationId(uuid(0x0000_A5C0_0007));

    // The owning adapter is the request handler for its own Thing.
    step(
        &mut w.state,
        KernelInput::Subscribe {
            route: handler_route(
                1,
                &w.owner,
                GrantTarget::PathGlob(PathGlob::any()),
            ),
        },
        at(0),
    )
    .expect("subscribe handler");

    // A Kid requests against the OWNED Thing: request routing and grants decide, not the
    // owner-fact rule.
    let effects = step(
        &mut w.state,
        KernelInput::Request {
            event: event(
                10,
                w.door,
                &path(DOOR_PATH),
                &lock_set,
                json!({ "locked": true }),
                &w.kid,
                EventKind::Request {
                    correlation_id: correlation,
                    deadline_ms: 5_000,
                },
            ),
        },
        at(1),
    )
    .expect("a non-owner request to an owned Thing must not be rejected");
    assert!(
        effects.iter().any(|e| matches!(e, KernelEffect::DeliverEvent { .. })),
        "the request must be dispatched to the owner handler, got {effects:?}"
    );
    assert_eq!(w.state.pending_request_count(), 1);

    // The owner answers, and the H2 response binding still governs the response.
    let effects = step(
        &mut w.state,
        KernelInput::Emit {
            event: event(
                11,
                w.door,
                &path(DOOR_PATH),
                &lock_ack,
                json!({ "ok": true }),
                &w.owner,
                EventKind::Response { correlation_id: correlation },
            ),
        },
        at(2),
    )
    .expect("the owner response must be accepted");
    let resolved = effects
        .iter()
        .find_map(|e| match e {
            KernelEffect::ResolveRequest { event, .. } => Some(event.clone()),
            _ => None,
        })
        .expect("the waiter must be resolved");
    assert_eq!(resolved.kind, EventKind::Response { correlation_id: correlation });
    assert_eq!(resolved.payload["ok"], true);
}

#[test]
fn pure_fact_on_an_unowned_thing_still_follows_the_emit_grant() {
    let mut w = pure_world();
    let motion = schema("motion@1");

    // `owner == None`, so the broad Emit grant alone authorizes the fact, exactly as before.
    step(
        &mut w.state,
        KernelInput::Emit {
            event: fact(
                1,
                w.derived,
                &path(DERIVED_PATH),
                &motion,
                json!({ "motion": false }),
                &w.kid,
            ),
        },
        at(1),
    )
    .expect("an unowned Thing keeps relying on the Emit grant");
    assert_eq!(
        w.state.retained_event(w.derived, &motion).unwrap().payload["motion"],
        false
    );

    // With no Emit grant at all the unowned Thing is still denied by grant evaluation.
    let stranger = principal("/principals/stranger");
    let err = step(
        &mut w.state,
        KernelInput::Emit {
            event: fact(
                2,
                w.derived,
                &path(DERIVED_PATH),
                &motion,
                json!({ "motion": true }),
                &stranger,
            ),
        },
        at(2),
    )
    .expect_err("no grant must still deny");
    assert!(matches!(err, CoreError::Denied(_)), "got {err:?}");
}

// ---------------------------------------------------------------------------
// Imperative shell (`EventBus`) — the same decision, reached through the shell.
// ---------------------------------------------------------------------------

struct ContextCaptureAdapter {
    manifest: AdapterManifest,
    tx: parking_lot::Mutex<Option<oneshot::Sender<AdapterContext>>>,
}

#[async_trait]
impl Adapter for ContextCaptureAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        if let Some(tx) = self.tx.lock().take() {
            let _ = tx.send(ctx);
        }
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        Ok(())
    }
}

fn register_schema(bus: &EventBus, raw: &str, retained: bool) -> SchemaName {
    let name = schema(raw);
    bus.schemas()
        .register(Schema::new(name.clone(), json!({})).with_retained(retained))
        .unwrap();
    name
}

fn allow_all(bus: &EventBus, who: &PrincipalId, actions: &[BusAction]) {
    for action in actions {
        bus.grants()
            .add_grant(Grant::new(
                who.clone(),
                *action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
}

const EVERY_ACTION: &[BusAction] = &[
    BusAction::Emit,
    BusAction::Receive,
    BusAction::Request,
    BusAction::Mount,
    BusAction::Spawn,
    BusAction::Approve,
    BusAction::RegisterSchema,
];

/// Starts the owning adapter and mounts the two Things it owns.
async fn adapter_owned_world(
    bus_id: &str,
) -> (
    Arc<EventBus>,
    Arc<Supervisor>,
    AdapterContext,
    PrincipalId,
    ThingId,
    ThingId,
) {
    let bus = EventBus::new(bus_id);
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let owner = principal("/adapters/zwave");
    let kid = principal("/principals/kid");
    let member = principal("/principals/member");

    for raw in ["lock@1", "motion@1"] {
        register_schema(&bus, raw, true);
    }
    for raw in ["lock.set@1", "lock.ack@1"] {
        register_schema(&bus, raw, false);
    }

    bus.grants().register_principal(
        owner.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    bus.grants()
        .register_principal(kid.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    bus.grants().register_principal(
        member.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );

    allow_all(&bus, &owner, EVERY_ACTION);
    // The H3 precondition: household roles hold a broad Emit grant on /**.
    allow_all(&bus, &kid, EVERY_ACTION);
    allow_all(&bus, &member, EVERY_ACTION);

    let (tx, rx) = oneshot::channel();
    let adapter = Arc::new(ContextCaptureAdapter {
        manifest: AdapterManifest {
            name: "zwave".to_string(),
            version: "0.1.0".to_string(),
            principal: owner.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: path("/adapters/zwave"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("lock@1"), schema("motion@1")],
            schemas_accepted: vec![schema("lock.set@1")],
            bus_grants: vec![],
            sandbox: vec![],
        },
        tx: parking_lot::Mutex::new(Some(tx)),
    });
    supervisor.start_root_adapter(adapter).unwrap();
    let ctx = rx.await.unwrap();

    // The adapter mounts both Things, recording itself as their authoritative owner.
    let door = ctx
        .register_thing(
            path("/adapters/zwave/front-door"),
            vec![schema("lock@1")],
            vec![schema("lock.set@1")],
        )
        .unwrap();
    let motion = ctx
        .register_thing(
            path("/adapters/zwave/hall-motion"),
            vec![schema("motion@1")],
            vec![],
        )
        .unwrap();
    assert_eq!(bus.paths().owner_of(door), Some(owner.clone()));
    assert_eq!(bus.paths().owner_of(motion), Some(owner.clone()));

    (bus, supervisor, ctx, owner, door, motion)
}

#[tokio::test]
async fn bus_non_owner_fact_on_an_adapter_owned_thing_is_denied_and_retained_is_untouched() {
    let (bus, supervisor, ctx, owner, door, motion) = adapter_owned_world("bus-owner-fact").await;
    let kid = principal("/principals/kid");
    let member = principal("/principals/member");
    let lock = schema("lock@1");
    let motion_s = schema("motion@1");
    let door_path = path("/adapters/zwave/front-door");
    let motion_path = path("/adapters/zwave/hall-motion");

    // The owning adapter publishes the authentic retained value.
    ctx.emit(Event::fact(
        door,
        door_path.clone(),
        lock.clone(),
        json!({ "locked": true }),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();
    assert_eq!(
        bus.retained_event(door, &lock).unwrap().payload["locked"],
        true
    );

    // H3 exploit 1: a Kid with a broad Emit grant on /** forges the front door's state.
    let err = bus
        .emit(Event::fact(
            door,
            door_path.clone(),
            lock.clone(),
            json!({ "locked": false }),
            kid.clone(),
            Origin::Human,
        ))
        .expect_err("a Kid must not be able to emit facts on an adapter-owned Thing");
    assert!(
        matches!(err, CoreError::Denied(_)),
        "expected CoreError::Denied, got {err:?}"
    );
    assert!(
        err.to_string().contains("cannot emit facts on thing"),
        "the denial must name the owner-fact rule, got: {err}"
    );
    assert_eq!(
        bus.retained_event(door, &lock).unwrap().payload["locked"],
        true,
        "retained state must still hold the owner's value"
    );

    // H3 exploit 2: a Member forges `motion@1` on the adapter-owned sensor.
    let err = bus
        .emit(Event::fact(
            motion,
            motion_path.clone(),
            motion_s.clone(),
            json!({ "motion": true }),
            member.clone(),
            Origin::Human,
        ))
        .expect_err("a Member must not be able to emit facts on an adapter-owned Thing");
    assert!(matches!(err, CoreError::Denied(_)), "got {err:?}");
    assert!(
        bus.retained_event(motion, &motion_s).is_none(),
        "the denied fact must never reach the retained map"
    );

    // The owner adapter itself still emits the same fact successfully.
    ctx.emit(Event::fact(
        motion,
        motion_path,
        motion_s.clone(),
        json!({ "motion": true }),
        owner,
        Origin::Adapter,
    ))
    .unwrap();
    assert_eq!(
        bus.retained_event(motion, &motion_s).unwrap().payload["motion"],
        true
    );

    supervisor.shutdown_all();
}

#[tokio::test]
async fn bus_non_owner_request_to_an_owned_thing_succeeds_and_unowned_facts_use_emit_grants() {
    let (bus, supervisor, ctx, owner, door, _motion) =
        adapter_owned_world("bus-owner-fact-request").await;
    let kid = principal("/principals/kid");
    let lock_set = schema("lock.set@1");
    let lock_ack = schema("lock.ack@1");
    let motion_s = schema("motion@1");
    let door_path = path("/adapters/zwave/front-door");

    // The owning adapter handles requests for its own Thing.
    let owner_sub = ctx.subscribe(
        RouteFilter::new(GrantTarget::Thing(door), SchemaPattern::Exact(lock_set.clone())),
        DeliveryClass::Latest { capacity: 8 },
    );
    let bus_bg = Arc::clone(&bus);
    let ack_bg = lock_ack.clone();
    let owner_bg = owner.clone();
    tokio::spawn(async move {
        if let Some(delivery) = owner_sub.recv().await {
            let _ = bus_bg.emit(Event::response_to(
                &delivery.event,
                ack_bg,
                json!({ "ok": true }),
                owner_bg,
                Origin::Adapter,
            ));
        }
    });

    // A non-owner Request to the OWNED Thing succeeds: request routing and grants decide.
    let response = bus
        .request(Event::request(
            door,
            door_path,
            lock_set,
            json!({ "locked": true }),
            2_000,
            kid.clone(),
            Origin::Human,
        ))
        .await
        .expect("a non-owner request to an owned Thing must not be rejected");
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "expected the owner's response, got {response:?}"
    );
    assert_eq!(response.payload["ok"], true);

    // An UNOWNED Thing keeps relying on the Emit grant alone.
    let derived = bus
        .paths()
        .register(path("/derived/estimate"), vec![motion_s.clone()], vec![])
        .unwrap();
    assert_eq!(bus.paths().owner_of(derived), None);
    bus.emit(Event::fact(
        derived,
        path("/derived/estimate"),
        motion_s.clone(),
        json!({ "motion": false }),
        kid,
        Origin::Human,
    ))
    .expect("an unowned Thing keeps relying on the Emit grant");
    assert_eq!(
        bus.retained_event(derived, &motion_s).unwrap().payload["motion"],
        false
    );

    supervisor.shutdown_all();
}

#[tokio::test]
async fn bus_non_owner_emit_of_fact_response_and_request_on_an_owned_thing_is_denied() {
    let (bus, supervisor, ctx, owner, door, _motion) =
        adapter_owned_world("bus-owner-fact-kinds").await;
    let kid = principal("/principals/kid");
    let lock = schema("lock@1");
    let lock_ack = schema("lock.ack@1");
    let lock_set = schema("lock.set@1");
    let door_path = path("/adapters/zwave/front-door");

    // The owning adapter publishes the authentic retained value.
    ctx.emit(Event::fact(
        door,
        door_path.clone(),
        lock.clone(),
        json!({ "locked": true }),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();
    assert_eq!(
        bus.retained_event(door, &lock).unwrap().payload["locked"],
        true
    );

    // 1. A `Fact` from a non-owner holding `Emit /**` is denied.
    let err = bus
        .emit(Event::fact(
            door,
            door_path.clone(),
            lock.clone(),
            json!({ "locked": false }),
            kid.clone(),
            Origin::Human,
        ))
        .expect_err("a non-owner Fact on an owned Thing must be denied");
    assert!(matches!(err, CoreError::Denied(_)), "got {err:?}");
    assert!(
        err.to_string().contains("cannot emit facts on thing"),
        "the denial must name the owner-fact rule, got: {err}"
    );

    // 2. A `Response` carrying a correlation id nobody is waiting on is denied too.
    let mut unsolicited = Event::fact(
        door,
        door_path.clone(),
        lock_ack.clone(),
        json!({ "ok": false }),
        kid.clone(),
        Origin::Human,
    );
    unsolicited.kind = EventKind::Response {
        correlation_id: CorrelationId::mint(),
    };
    let err = bus
        .emit(unsolicited)
        .expect_err("an unsolicited Response from a non-owner on an owned Thing must be denied");
    assert!(matches!(err, CoreError::Denied(_)), "got {err:?}");
    assert!(
        err.to_string().contains("cannot emit a response on thing"),
        "the denial must name the owner-response rule, got: {err}"
    );

    // 3. A `Request` may never travel through `emit()` at all.
    let mut forged_request = Event::fact(
        door,
        door_path.clone(),
        lock_set.clone(),
        json!({ "locked": false }),
        kid.clone(),
        Origin::Human,
    );
    forged_request.kind = EventKind::Request {
        correlation_id: CorrelationId::mint(),
        deadline_ms: 5_000,
    };
    let err = bus
        .emit(forged_request)
        .expect_err("emit() must refuse an EventKind::Request");
    assert!(matches!(err, CoreError::Denied(_)), "got {err:?}");
    assert!(
        err.to_string().contains("request()"),
        "the denial must name the request path, got: {err}"
    );

    // None of the three touched retained state, and no waiter was registered.
    assert_eq!(
        bus.retained_event(door, &lock).unwrap().payload["locked"],
        true,
        "retained state must still hold the owner's value"
    );
    assert!(bus.retained_event(door, &lock_ack).is_none());
    assert_eq!(bus.pending_request_count(), 0);

    // The owner itself may still answer on its own Thing.
    let mut owner_response = Event::fact(
        door,
        door_path,
        lock_ack,
        json!({ "ok": true }),
        owner,
        Origin::Adapter,
    );
    owner_response.kind = EventKind::Response {
        correlation_id: CorrelationId::mint(),
    };
    bus.emit(owner_response)
        .expect("the owner may answer on its own Thing");

    supervisor.shutdown_all();
}
