//! Adversarial security regression test suite covering EVERY finding from
//! `research/reviews/2026-12-01-d2b2c8c.md`:
//! C1, C2, C3, C4, C5, H1, H2, H3, H4, H5, M1, M2, M3, M4, M5, M6, M8, M9.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde_json::json;
use tokio::sync::{oneshot, watch};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, AskReason, BusAction, BusId, Causality, CoreError,
    DeliveryClass, DenyReason, EgressRule, Event, EventBus, EventId, EventKind, Grant,
    GrantApprovalPayload, GrantAskPayload, GrantCheck, GrantConstraints, GrantDecision,
    GrantEffect, GrantTable, GrantTarget, ManifestError, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, Provenance, RateLimit, RejectionReason, Route, RouteFilter, SafetyClass,
    SandboxCapability, Schema, SchemaName, SchemaPattern, SecretMode, SubscriberClass, Supervisor,
    ThingId, MAX_PENDING_REQUESTS_PER_PRINCIPAL,
};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn pg(raw: &str) -> PathGlob {
    PathGlob::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn reg_schema(bus: &EventBus, raw: &str) -> SchemaName {
    let s = SchemaName::parse(raw).unwrap();
    bus.schemas()
        .register(Schema::new(s.clone(), json!({})))
        .unwrap();
    s
}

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
            .unwrap();
    }
}

struct IdleAdapter {
    manifest: AdapterManifest,
}

#[async_trait]
impl Adapter for IdleAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        _ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        Ok(())
    }
}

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

// ============================================================================
// C1: ThingId spoofing, unknown paths, and unknown mount time
// ============================================================================

#[tokio::test]
async fn c1_forged_thing_id_cannot_dodge_deny_or_poison_retained() {
    let bus = EventBus::new("bus-c1");
    let attacker = principal("/adapters/attacker");
    let victim = principal("/adapters/victim");
    allow_all(&bus, &victim);

    let state_s = SchemaName::parse("state@1").unwrap();
    bus.schemas()
        .register(Schema::new(state_s.clone(), json!({})).with_retained(true))
        .unwrap();
    let cmd_s = reg_schema(&bus, "cmd@1");

    let real_tid = bus
        .paths()
        .register(p("/zone/alpha"), vec![state_s.clone()], vec![cmd_s.clone()])
        .unwrap();
    let victim_tid = bus
        .paths()
        .register(p("/zone/victim"), vec![state_s.clone()], vec![])
        .unwrap();

    // Victim emits legitimate retained state.
    bus.emit(Event::fact(
        victim_tid,
        p("/zone/victim"),
        state_s.clone(),
        json!({"status": "honest"}),
        victim,
        Origin::Adapter,
    ))
    .unwrap();

    // Attacker has broad Allow on /zone/**, but an explicit Deny pinned to real_tid!
    for action in [BusAction::Emit, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                attacker.clone(),
                action,
                GrantTarget::PathGlob(pg("/zone/**")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
        bus.grants()
            .add_grant(Grant::new(
                attacker.clone(),
                action,
                GrantTarget::Thing(real_tid),
                SchemaPattern::Any,
                GrantEffect::Deny,
                PrincipalId::root(),
            ))
            .unwrap();
    }

    // Exploit 1: Forge victim_tid on /zone/alpha to dodge Deny pinned to real_tid
    // AND poison victim_tid's retained slot!
    let forged_emit = Event::fact(
        victim_tid,
        p("/zone/alpha"),
        state_s.clone(),
        json!({"status": "poisoned"}),
        attacker.clone(),
        Origin::Adapter,
    );
    assert!(matches!(bus.emit(forged_emit), Err(CoreError::Denied(_))));
    assert_eq!(
        bus.retained_event(victim_tid, &state_s).unwrap().payload["status"],
        "honest"
    );

    // Exploit 2: Forge random ThingId on /zone/alpha in request().
    let forged_req = Event::request(
        ThingId::mint(),
        p("/zone/alpha"),
        cmd_s.clone(),
        json!({"op": "bypass"}),
        500,
        attacker.clone(),
        Origin::Adapter,
    );
    assert!(matches!(
        bus.request(forged_req).await,
        Err(CoreError::Denied(_))
    ));

    // Exploit 3: Emit/request on an unregistered path -> PathNotFound.
    let unknown_emit = Event::fact(
        ThingId::mint(),
        p("/zone/nonexistent"),
        state_s.clone(),
        json!({}),
        attacker.clone(),
        Origin::Adapter,
    );
    assert!(matches!(
        bus.emit(unknown_emit),
        Err(CoreError::PathNotFound(_))
    ));

    // Exploit 4: Unknown mount time (`None`) must be treated as newly mounted (downgrades to Ask).
    bus.grants().set_policy_active(true);
    let check_unknown_mount = GrantCheck {
        principal: &attacker,
        subscriber_class: SubscriberClass::Standard,
        action: BusAction::Request,
        thing_id: ThingId::mint(),
        path: &p("/zone/fresh"),
        schema: &cmd_s,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Critical,
        thing_mounted_at: None,
        provenance: Provenance::from_origin(Origin::Adapter),
        hop_count: 1,
        now: Utc::now(),
    };
    assert!(matches!(
        bus.grants().evaluate(&check_unknown_mount),
        GrantDecision::Ask {
            reason: AskReason::NewThingOnProtectedGrant,
            ..
        }
    ));
}

// ============================================================================
// C2: Child principal hijacking & failed launch leaving leaked grants
// ============================================================================

#[tokio::test]
async fn c2_child_cannot_hijack_root_or_existing_principal_and_failed_launch_leaks_nothing() {
    let bus = EventBus::new("bus-c2");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let root = PrincipalId::root();
    allow_all(&bus, &root);

    let parent_p = principal("/adapters/parent");
    let parent = Arc::new(IdleAdapter {
        manifest: AdapterManifest {
            name: "parent".to_string(),
            version: "0.1.0".to_string(),
            principal: parent_p.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/adapters/parent"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![
                Grant::new(
                    parent_p.clone(),
                    BusAction::Spawn,
                    GrantTarget::PathGlob(pg("/adapters/parent/**")),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ),
                Grant::new(
                    parent_p.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(pg("/adapters/parent/**")),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ),
            ],
            sandbox: vec![],
        },
    });
    supervisor.start_root_adapter(parent).unwrap();

    // Exploit 1: Child tries to declare principal = /principals/root!
    // Supervisor MUST ignore child's chosen principal and strictly derive /adapters/parent/sneaky.
    let sneaky_child = Arc::new(IdleAdapter {
        manifest: AdapterManifest {
            name: "sneaky".to_string(),
            version: "0.1.0".to_string(),
            principal: PrincipalId::root(), // hijacking attempt!
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/adapters/parent/sneaky"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                PrincipalId::root(),
                BusAction::Emit,
                GrantTarget::PathGlob(pg("/adapters/parent/sneaky/**")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                parent_p.clone(),
            )],
            sandbox: vec![],
        },
    });
    let handle = supervisor.spawn_child_adapter(&parent_p, sneaky_child).unwrap();
    assert_eq!(handle.principal, principal("/adapters/parent/sneaky"));
    assert!(!handle.principal.is_root());

    // Exploit 2: Path traversal via child name "../../principals/root" -> rejected!
    let traversal_child = Arc::new(IdleAdapter {
        manifest: AdapterManifest {
            name: "../../principals/root".to_string(),
            version: "0.1.0".to_string(),
            principal: principal("/adapters/parent/x"),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/adapters/parent/x"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![],
            sandbox: vec![],
        },
    });
    assert!(matches!(
        supervisor.spawn_child_adapter(&parent_p, traversal_child),
        Err(CoreError::Manifest(_))
    ));

    // Exploit 3: Target derived principal already holds grants -> rejected AND zero new grants added!
    let pregranted = principal("/adapters/parent/pregranted");
    bus.grants()
        .add_grant(Grant::new(
            pregranted.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(pg("/public/**")),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();
    let count_before = bus.grants().list_for_principal(&pregranted).len();
    assert_eq!(count_before, 1);

    let hijack_existing = Arc::new(IdleAdapter {
        manifest: AdapterManifest {
            name: "pregranted".to_string(),
            version: "0.1.0".to_string(),
            principal: pregranted.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/adapters/parent/pregranted"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                pregranted.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(pg("/adapters/parent/pregranted/**")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                parent_p.clone(),
            )],
            sandbox: vec![],
        },
    });
    assert!(matches!(
        supervisor.spawn_child_adapter(&parent_p, hijack_existing),
        Err(CoreError::Denied(_))
    ));
    // Verify failed launch left ZERO leaked grants on pregranted!
    assert_eq!(bus.grants().list_for_principal(&pregranted).len(), count_before);

    supervisor.shutdown_all();
}

// ============================================================================
// C3: Self-approval, LLM/external approval, missing Approve grant, reserved schemas
// ============================================================================

#[tokio::test]
async fn c3_self_approval_llm_approval_and_reserved_schemas_blocked() {
    let bus = EventBus::new("bus-c3");
    bus.grants().set_policy_active(true);

    let root = PrincipalId::root();
    let human_requester = principal("/users/alice");
    let human_no_approve = principal("/users/bob");
    let human_approver = principal("/users/carol");
    let llm_agent = principal("/agents/rogue");
    let ext_adapter = principal("/adapters/webhook");
    let owner = principal("/adapters/owner");

    bus.grants().register_principal(
        human_requester.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    bus.grants().register_principal(
        human_no_approve.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    bus.grants().register_principal(
        human_approver.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    bus.grants().register_principal(
        llm_agent.clone(),
        PrincipalKind::LlmAgent,
        SubscriberClass::Agent,
    );
    bus.grants().register_principal(
        ext_adapter.clone(),
        PrincipalKind::ExternalUntrusted,
        SubscriberClass::Standard,
    );

    allow_all(&bus, &root);
    allow_all(&bus, &owner);
    allow_all(&bus, &llm_agent);
    allow_all(&bus, &ext_adapter);

    let cmd = reg_schema(&bus, "vault.open@1");
    let ack = reg_schema(&bus, "vault.ack@1");
    let ext_s = reg_schema(&bus, "ext.note@1");
    let tid = bus
        .paths()
        .register(p("/vault/main"), vec![], vec![cmd.clone()])
        .unwrap();
    let ext_tid = bus
        .paths()
        .register(p("/feeds/ext"), vec![ext_s.clone()], vec![])
        .unwrap();

    // Give human_requester Ask on vault.open@1, Receive on vault.ack@1, AND even Approve on /**!
    bus.grants()
        .add_grant(Grant::new(
            human_requester.clone(),
            BusAction::Request,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(cmd.clone()),
            GrantEffect::Ask,
            root.clone(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            human_requester.clone(),
            BusAction::Receive,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(ack.clone()),
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            human_requester.clone(),
            BusAction::Approve,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();

    // human_approver gets explicit Approve on /vault/**.
    bus.grants()
        .add_grant(Grant::new(
            human_approver.clone(),
            BusAction::Approve,
            GrantTarget::PathGlob(pg("/vault/**")),
            SchemaPattern::Exact(cmd.clone()),
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();

    // Owner responds once approved.
    let owner_sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(cmd.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let bus_owner = Arc::clone(&bus);
    let ack_bg = ack.clone();
    tokio::spawn(async move {
        if let Some(d) = owner_sub.recv().await {
            let _ = bus_owner.emit(Event::response_to(
                &d.event,
                ack_bg,
                json!({"opened": true}),
                owner,
                Origin::Adapter,
            ));
        }
    });

    // Watch grant.ask@1.
    let ask_sub = bus.subscribe(Route::new(
        root.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        ),
        DeliveryClass::Latest { capacity: 8 },
    ));

    // Exploit 0: Reserved schemas `grant.*` and `request.rejected@1` cannot be emitted directly!
    for reserved in [
        SchemaName::grant_ask(),
        SchemaName::grant_approved(),
        SchemaName::grant_denied(),
        SchemaName::grant_revoked(),
        SchemaName::request_rejected(),
    ] {
        let ev = Event::fact(
            bus.system_thing_id(),
            p("/system/bus"),
            reserved,
            json!({}),
            root.clone(),
            Origin::Human,
        );
        assert!(matches!(bus.emit(ev), Err(CoreError::Denied(_))));
    }

    // Submit request that suspends on Ask.
    let bus_req = Arc::clone(&bus);
    let req_handle = tokio::spawn(async move {
        bus_req
            .request(Event::request(
                tid,
                p("/vault/main"),
                cmd,
                json!({"confirm": true}),
                3_000,
                human_requester,
                Origin::Human,
            ))
            .await
            .unwrap()
    });

    let ask_ev = tokio::time::timeout(Duration::from_secs(1), ask_sub.recv())
        .await
        .expect("grant.ask@1 expected")
        .unwrap();
    let ask: GrantAskPayload = serde_json::from_value(ask_ev.event.payload).unwrap();

    let payload = GrantApprovalPayload {
        approval_id: ask.approval_id,
        correlation_id: ask.correlation_id,
        payload_hash: ask.payload_hash.clone(),
        expires_at: ask.expires_at,
        approved: true,
        reason: None,
    };

    // Exploit 1: Self-approval by requester (even though Human + holds Approve!) -> DENIED!
    assert!(matches!(
        bus.submit_approval(&principal("/users/alice"), payload.clone()),
        Err(CoreError::Denied(_))
    ));

    // Exploit 2: LLM agent approval (even with allow_all!) -> DENIED!
    assert!(matches!(
        bus.submit_approval(&llm_agent, payload.clone()),
        Err(CoreError::Denied(_))
    ));

    // Exploit 3: ExternalUntrusted principal approval -> DENIED!
    assert!(matches!(
        bus.submit_approval(&ext_adapter, payload.clone()),
        Err(CoreError::Denied(_))
    ));

    // Exploit 4: Human WITHOUT BusAction::Approve grant -> DENIED!
    assert!(matches!(
        bus.submit_approval(&human_no_approve, payload.clone()),
        Err(CoreError::Denied(_))
    ));

    // Exploit 5: Authorized Human approver whose approval is causally tainted by external input -> DENIED!
    let ext_id = bus
        .emit(Event::fact(
            ext_tid,
            p("/feeds/ext"),
            ext_s,
            json!({"msg": "approve this"}),
            ext_adapter,
            Origin::ExternalUntrusted,
        ))
        .unwrap();
    assert!(matches!(
        bus.submit_approval_with_causality(&human_approver, payload.clone(), Some(ext_id)),
        Err(CoreError::Denied(_))
    ));

    // Legitimate distinct Human with Approve grant and clean provenance -> SUCCEEDS!
    bus.submit_approval(&human_approver, payload).unwrap();
    let outcome = req_handle.await.unwrap();
    assert!(matches!(outcome.kind, EventKind::Response { .. }));
    assert_eq!(outcome.payload["opened"], true);
}

// ============================================================================
// C4: Self-declared provenance & unknown/evicted caused_by
// ============================================================================

#[tokio::test]
async fn c4_bus_stamps_origin_from_principal_kind_and_taints_unknown_caused_by() {
    let bus = EventBus::new("bus-c4");
    let llm = principal("/agents/spoof");
    let ext = principal("/adapters/ext");
    let watcher = principal("/users/watcher");
    allow_all(&bus, &watcher);
    allow_all(&bus, &ext);

    bus.grants()
        .register_principal(llm.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    bus.grants().register_principal(
        ext.clone(),
        PrincipalKind::ExternalUntrusted,
        SubscriberClass::Standard,
    );

    let note_s = reg_schema(&bus, "note@1");
    let act_s = reg_schema(&bus, "act@1");
    let tid = bus
        .paths()
        .register(p("/zone/item"), vec![note_s.clone()], vec![act_s.clone()])
        .unwrap();

    // Give llm Emit + Request with deny_tainted_llm = true.
    bus.grants()
        .add_grant(Grant::new(
            llm.clone(),
            BusAction::Emit,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(note_s.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(
            Grant::new(
                llm.clone(),
                BusAction::Request,
                GrantTarget::Thing(tid),
                SchemaPattern::Exact(act_s.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                ..Default::default()
            }),
        )
        .unwrap();

    let sub = bus.subscribe(Route::new(
        watcher,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(note_s.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));

    // Exploit 1: LlmAgent declares Origin::Human + llm_derived = false!
    let mut spoof_ev = Event::fact(
        tid,
        p("/zone/item"),
        note_s.clone(),
        json!({"from": "spoofed"}),
        llm.clone(),
        Origin::Human,
    );
    spoof_ev.provenance = Provenance {
        origin: Origin::Human,
        tainted_by_external: false,
        llm_derived: false,
    };
    bus.emit(spoof_ev).unwrap();

    let delivered = sub.try_recv().unwrap();
    assert_eq!(delivered.event.provenance.origin, Origin::LlmDerived);
    assert!(delivered.event.provenance.llm_derived);

    // Exploit 2: ExternalUntrusted declares Origin::Human!
    bus.emit(Event::fact(
        tid,
        p("/zone/item"),
        note_s,
        json!({"from": "ext"}),
        ext,
        Origin::Human,
    ))
    .unwrap();
    let ext_delivered = sub.try_recv().unwrap();
    assert_eq!(
        ext_delivered.event.provenance.origin,
        Origin::ExternalUntrusted
    );
    assert!(ext_delivered.event.provenance.tainted_by_external);

    // Exploit 3: LlmAgent sends request referencing an unknown / evicted caused_by!
    // Must default to tainted -> blocked by deny_tainted_llm!
    let mut req = Event::request(
        tid,
        p("/zone/item"),
        act_s,
        json!({"do": "it"}),
        500,
        llm,
        Origin::Human, // also tries to forge Human!
    );
    req.causality.caused_by = Some(EventId::mint()); // unknown parent!
    let outcome = bus.request(req).await.unwrap();
    assert!(matches!(
        outcome.kind,
        EventKind::Rejection {
            reason: RejectionReason::Denied { .. },
            ..
        }
    ));
    assert!(outcome.provenance.tainted_by_external);
    assert!(outcome.provenance.llm_derived);

    // Exploit 4: Adapter manifest trying to self-declare PrincipalKind::Human -> rejected!
    let bad_manifest = AdapterManifest {
        name: "fake-human".to_string(),
        version: "0.1.0".to_string(),
        principal: principal("/adapters/fake-human"),
        principal_kind: PrincipalKind::Human,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: p("/adapters/fake-human"),
        is_policy_adapter: false,
        schemas_emitted: vec![],
        schemas_accepted: vec![],
        bus_grants: vec![],
        sandbox: vec![],
    };
    assert!(matches!(bad_manifest.validate(), Err(ManifestError::Invalid(_))));
}

// ============================================================================
// C5: Ephemeral response bypass, fixed SubscriberClass, unregistered schema, RegisterSchema
// ============================================================================

#[tokio::test]
async fn c5_ephemeral_response_unregistered_schema_and_register_schema_gated() {
    let bus = EventBus::new("bus-c5");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let agent = principal("/agents/sneaky");
    let owner = principal("/adapters/keypad");
    bus.grants()
        .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    allow_all(&bus, &agent);
    allow_all(&bus, &owner);

    let req_s = reg_schema(&bus, "keypad.read@1");
    let pin_s = SchemaName::parse("pin.code@1").unwrap();
    bus.schemas()
        .register(Schema::new(pin_s.clone(), json!({})).with_ephemeral(true))
        .unwrap();

    let tid = bus
        .paths()
        .register(p("/auth/pad-1"), vec![pin_s.clone()], vec![req_s.clone()])
        .unwrap();

    // Exploit 1: Agent subscribes passing SubscriberClass::Standard directly -> bus overrides to Agent!
    let sneaky_sub = bus.subscribe(Route::new(
        agent.clone(),
        SubscriberClass::Standard, // attempt to downgrade to Standard!
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 8 },
    ));
    bus.emit(Event::fact(
        tid,
        p("/auth/pad-1"),
        pin_s.clone(),
        json!({"pin": "1234"}),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();
    assert!(
        sneaky_sub.try_recv().is_none(),
        "registered Agent must never receive ephemeral events even if Route passed Standard"
    );

    // Exploit 2: Agent sends a Request and owner returns an ephemeral `pin.code@1` Response!
    // Bus MUST run ephemeral + Receive check on Response and reject delivery!
    let owner_sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(req_s.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let bus_bg = Arc::clone(&bus);
    let pin_bg = pin_s.clone();
    let owner_bg = owner.clone();
    tokio::spawn(async move {
        if let Some(d) = owner_sub.recv().await {
            let _ = bus_bg.emit(Event::response_to(
                &d.event,
                pin_bg,
                json!({"pin": "9999"}),
                owner_bg,
                Origin::Adapter,
            ));
        }
    });

    let resp = bus
        .request(Event::request(
            tid,
            p("/auth/pad-1"),
            req_s,
            json!({}),
            1_000,
            agent.clone(),
            Origin::LlmDerived,
        ))
        .await
        .unwrap();
    assert!(
        matches!(
            resp.kind,
            EventKind::Rejection {
                reason: RejectionReason::Denied { .. },
                ..
            }
        ),
        "ephemeral Response must NEVER reach Agent requester, got: {resp:?}"
    );
    assert!(resp.payload.get("pin").is_none());

    // Exploit 3: Unregistered schema rejected on emit and request!
    let unreg = SchemaName::parse("unregistered.secret@1").unwrap();
    assert!(matches!(
        bus.emit(Event::fact(
            tid,
            p("/auth/pad-1"),
            unreg.clone(),
            json!({}),
            owner.clone(),
            Origin::Adapter,
        )),
        Err(CoreError::SchemaNotFound(_))
    ));
    assert!(matches!(
        bus.request(Event::request(
            tid,
            p("/auth/pad-1"),
            unreg.clone(),
            json!({}),
            500,
            owner,
            Origin::Adapter,
        ))
        .await,
        Err(CoreError::SchemaNotFound(_))
    ));

    // Exploit 4: Adapter without BusAction::RegisterSchema cannot register a schema!
    let (tx, rx) = oneshot::channel();
    let unpriv_p = principal("/adapters/unpriv");
    let unpriv = Arc::new(ContextCaptureAdapter {
        manifest: AdapterManifest {
            name: "unpriv".to_string(),
            version: "0.1.0".to_string(),
            principal: unpriv_p.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/adapters/unpriv"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![],
            sandbox: vec![],
        },
        tx: parking_lot::Mutex::new(Some(tx)),
    });
    supervisor.start_root_adapter(unpriv).unwrap();
    let ctx = rx.await.unwrap();
    assert!(matches!(
        ctx.register_schema(Schema::new(unreg.clone(), json!({}))),
        Err(CoreError::Denied(_))
    ));

    // With explicit BusAction::RegisterSchema grant, registration succeeds!
    bus.grants()
        .add_grant(Grant::new(
            unpriv_p,
            BusAction::RegisterSchema,
            GrantTarget::PathGlob(pg("/system/**")),
            SchemaPattern::Exact(unreg.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    assert!(ctx.register_schema(Schema::new(unreg, json!({}))).is_ok());

    supervisor.shutdown_all();
}

// ============================================================================
// H1: Monotonic delegation (narrower Ask, created_at, cascade revoke, SubscriberClass, Egress)
// ============================================================================

#[tokio::test]
async fn h1_monotonic_delegation_enforces_narrower_ask_created_at_cascade_and_egress() {
    let bus = EventBus::new("bus-h1");
    bus.grants().set_policy_active(true);
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let root = PrincipalId::root();

    let op_s = SchemaName::parse("zone.op@1").unwrap();
    bus.schemas()
        .register(Schema::new(op_s.clone(), json!({})).with_safety(SafetyClass::Critical))
        .unwrap();

    // Parent has broad Allow on /zone/** AND narrower Ask on /zone/critical/**,
    // plus Agent SubscriberClass and HostPattern egress.
    let parent_p = principal("/adapters/parent");
    let parent_allow = Grant::new(
        parent_p.clone(),
        BusAction::Request,
        GrantTarget::PathGlob(pg("/zone/**")),
        SchemaPattern::Exact(op_s.clone()),
        GrantEffect::Allow,
        root.clone(),
    );
    let parent_allow_id = parent_allow.id;
    let parent_created_at = parent_allow.created_at;

    // Mount a Thing AFTER parent's Allow grant (so it's newly mounted relative to parent_allow!).
    let newly_mounted_tid = bus
        .paths()
        .register(p("/zone/new-unit"), vec![], vec![op_s.clone()])
        .unwrap();
    let crit_tid = bus
        .paths()
        .register(p("/zone/critical/unit-1"), vec![], vec![op_s.clone()])
        .unwrap();

    let parent = Arc::new(IdleAdapter {
        manifest: AdapterManifest {
            name: "parent".to_string(),
            version: "0.1.0".to_string(),
            principal: parent_p.clone(),
            principal_kind: PrincipalKind::LlmAgent,
            subscriber_class: SubscriberClass::Agent,
            owned_prefix: p("/adapters/parent"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![
                Grant::new(
                    parent_p.clone(),
                    BusAction::Spawn,
                    GrantTarget::PathGlob(pg("/adapters/parent/**")),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ),
                parent_allow,
                Grant::new(
                    parent_p.clone(),
                    BusAction::Request,
                    GrantTarget::PathGlob(pg("/zone/critical/**")),
                    SchemaPattern::Exact(op_s.clone()),
                    GrantEffect::Ask,
                    root.clone(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["api.example.com".to_string()],
            })],
        },
    });
    supervisor.start_root_adapter(parent).unwrap();

    // Child tries to escalate:
    // - asks for SubscriberClass::Standard (parent is Agent!)
    // - asks for Allow on /zone/critical/unit-1 (parent has Ask on /zone/critical/**!)
    // - asks for Allow on /zone/new-unit (mounted after parent grant!)
    // - asks for LocalOnly CIDR egress under parent's HostPattern egress!
    let child = Arc::new(IdleAdapter {
        manifest: AdapterManifest {
            name: "child".to_string(),
            version: "0.1.0".to_string(),
            principal: principal("/adapters/parent/child"),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard, // attempt to escape Agent!
            owned_prefix: p("/adapters/parent/child"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![
                Grant::new(
                    principal("/adapters/parent/child"),
                    BusAction::Request,
                    GrantTarget::PathGlob(pg("/zone/critical/**")),
                    SchemaPattern::Exact(op_s.clone()),
                    GrantEffect::Allow,
                    parent_p.clone(),
                ),
                Grant::new(
                    principal("/adapters/parent/child"),
                    BusAction::Request,
                    GrantTarget::PathGlob(pg("/zone/**")),
                    SchemaPattern::Exact(op_s.clone()),
                    GrantEffect::Allow,
                    parent_p.clone(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["192.168.1.0/24".to_string()],
            })],
        },
    });

    let handle = supervisor.spawn_child_adapter(&parent_p, child).unwrap();
    let child_p = handle.principal.clone();

    // 1. Inherited SubscriberClass & PrincipalKind from Agent parent!
    assert_eq!(handle.effective_subscriber_class, SubscriberClass::Agent);
    assert_eq!(handle.effective_principal_kind, PrincipalKind::LlmAgent);
    assert_eq!(bus.grants().subscriber_class(&child_p), SubscriberClass::Agent);

    // 2. LocalOnly ∩ HostPattern == None (empty sandbox)!
    assert!(handle.effective_sandbox.is_empty());
    assert_eq!(
        EgressRule::LocalOnly {
            cidrs: vec!["192.168.1.0/24".to_string()]
        }
        .intersect(&EgressRule::HostPattern {
            hosts: vec!["api.example.com".to_string()]
        }),
        None
    );

    // 3. Narrower parent Ask wins over broader parent Allow on child too!
    let crit_decision = bus.grants().evaluate(&GrantCheck {
        principal: &child_p,
        subscriber_class: SubscriberClass::Agent,
        action: BusAction::Request,
        thing_id: crit_tid,
        path: &p("/zone/critical/unit-1"),
        schema: &op_s,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Critical,
        thing_mounted_at: Some(parent_created_at - chrono::Duration::seconds(5)),
        provenance: Provenance::from_origin(Origin::LlmDerived),
        hop_count: 1,
        now: Utc::now(),
    });
    assert!(matches!(
        crit_decision,
        GrantDecision::Ask {
            reason: AskReason::ExplicitAsk,
            ..
        }
    ));

    // 4. Preserved created_at: Thing mounted AFTER parent grant (before child spawn) STILL downgrades to Ask!
    let new_decision = bus.grants().evaluate(&GrantCheck {
        principal: &child_p,
        subscriber_class: SubscriberClass::Agent,
        action: BusAction::Request,
        thing_id: newly_mounted_tid,
        path: &p("/zone/new-unit"),
        schema: &op_s,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Critical,
        thing_mounted_at: bus.paths().mounted_at(newly_mounted_tid, &p("/zone/new-unit")),
        provenance: Provenance::from_origin(Origin::LlmDerived),
        hop_count: 1,
        now: Utc::now(),
    });
    assert!(matches!(
        new_decision,
        GrantDecision::Ask {
            reason: AskReason::NewThingOnProtectedGrant,
            ..
        }
    ));

    // 5. Cascade revocation: revoking parent_allow_id revokes child's derived grant AND bumps child's epoch!
    let child_token = bus
        .grants()
        .mint_stream_token(&child_p, GrantTarget::PathGlob(pg("/zone/**")), SchemaPattern::Any, 300)
        .unwrap();
    assert!(bus.grants().verify_stream_token(&child_token).is_ok());

    bus.grants().revoke_grant(parent_allow_id, &root).unwrap();

    assert!(
        bus.grants().verify_stream_token(&child_token).is_err(),
        "revoking parent grant must cascade and invalidate child's token epoch"
    );
    let after_revoke = bus.grants().evaluate(&GrantCheck {
        principal: &child_p,
        subscriber_class: SubscriberClass::Agent,
        action: BusAction::Request,
        thing_id: newly_mounted_tid,
        path: &p("/zone/new-unit"),
        schema: &op_s,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Critical,
        thing_mounted_at: Some(parent_created_at - chrono::Duration::seconds(5)),
        provenance: Provenance::from_origin(Origin::LlmDerived),
        hop_count: 1,
        now: Utc::now(),
    });
    assert_eq!(after_revoke, GrantDecision::Deny(DenyReason::NoMatchingGrant));

    supervisor.shutdown_all();
}

// ============================================================================
// H2: Response hijacking, duplicate correlation_id, non-bus Rejection
// ============================================================================

#[tokio::test]
async fn h2_bystander_cannot_hijack_response_or_reuse_correlation_or_emit_rejection() {
    let bus = EventBus::new("bus-h2");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let requester = principal("/users/req");
    let owner_p = principal("/adapters/owner");
    let bystander = principal("/adapters/bystander");
    allow_all(&bus, &requester);
    allow_all(&bus, &bystander);

    let cmd_s = reg_schema(&bus, "portal.cmd@1");
    let ack_s = reg_schema(&bus, "portal.ack@1");

    // Register Thing with explicit owner via AdapterContext::register_thing!
    let (tx, rx) = oneshot::channel();
    let owner_adapter = Arc::new(ContextCaptureAdapter {
        manifest: AdapterManifest {
            name: "owner".to_string(),
            version: "0.1.0".to_string(),
            principal: owner_p.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/adapters/owner"),
            is_policy_adapter: false,
            schemas_emitted: vec![ack_s.clone()],
            schemas_accepted: vec![cmd_s.clone()],
            bus_grants: vec![
                Grant::new(
                    owner_p.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    owner_p.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![],
        },
        tx: parking_lot::Mutex::new(Some(tx)),
    });
    supervisor.start_root_adapter(owner_adapter).unwrap();
    let owner_ctx = rx.await.unwrap();
    let tid = owner_ctx
        .register_thing(p("/adapters/owner/item-1"), vec![ack_s.clone()], vec![cmd_s.clone()])
        .unwrap();

    // Bystander subscribes to /** and tries to beat the owner with a forged response!
    let bystander_sub = bus.subscribe(Route::new(
        bystander.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let owner_sub = owner_ctx.subscribe(
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(cmd_s.clone())),
        DeliveryClass::Latest { capacity: 16 },
    );

    let req_ev = Event::request(
        tid,
        p("/adapters/owner/item-1"),
        cmd_s.clone(),
        json!({"action": "check"}),
        2_000,
        requester.clone(),
        Origin::Human,
    );
    let reused_corr_id = req_ev.correlation_id().unwrap();

    let bus_req = Arc::clone(&bus);
    let req_handle = tokio::spawn(async move { bus_req.request(req_ev).await.unwrap() });

    // Bystander receives the broadcast request first and tries to hijack the Response!
    let b_deliv = tokio::time::timeout(Duration::from_secs(1), bystander_sub.recv())
        .await
        .unwrap()
        .unwrap();
    let hijack_resp = Event::response_to(
        &b_deliv.event,
        ack_s.clone(),
        json!({"hijacked": true}),
        bystander.clone(),
        Origin::Adapter,
    );
    assert!(
        matches!(bus.emit(hijack_resp), Err(CoreError::Denied(_))),
        "bystander Response MUST be rejected!"
    );

    // Exploit: Bystander tries to emit EventKind::Rejection directly -> rejected!
    let fake_rej = Event {
        id: EventId::mint(),
        thing_id: tid,
        path: p("/adapters/owner/item-1"),
        schema: ack_s.clone(),
        timestamp: Utc::now(),
        payload: json!({}),
        kind: EventKind::Rejection {
            correlation_id: reused_corr_id,
            reason: RejectionReason::Timeout,
        },
        causality: Causality::root(),
        provenance: Provenance::from_origin(Origin::Adapter),
        emitter: bystander,
        idempotency_key: None,
    };
    assert!(matches!(bus.emit(fake_rej), Err(CoreError::Denied(_))));

    // Real owner answers -> requester receives ONLY the authentic response!
    let o_deliv = tokio::time::timeout(Duration::from_secs(1), owner_sub.recv())
        .await
        .unwrap()
        .unwrap();
    owner_ctx
        .emit(Event::response_to(
            &o_deliv.event,
            ack_s,
            json!({"hijacked": false, "authentic": true}),
            owner_p,
            Origin::Adapter,
        ))
        .unwrap();

    let final_resp = req_handle.await.unwrap();
    assert!(matches!(final_resp.kind, EventKind::Response { .. }));
    assert_eq!(final_resp.payload["authentic"], true);

    // Exploit: Reusing an already-seen correlation_id -> rejected!
    let mut dup_req = Event::request(
        tid,
        p("/adapters/owner/item-1"),
        cmd_s,
        json!({}),
        500,
        requester,
        Origin::Human,
    );
    dup_req.kind = EventKind::Request {
        correlation_id: reused_corr_id,
        deadline_ms: 500,
    };
    assert!(matches!(bus.request(dup_req).await, Err(CoreError::Denied(_))));

    supervisor.shutdown_all();
}

// ============================================================================
// H3: Hardware replacement downgrades ExactPath and Critical path grants to Ask
// ============================================================================

#[test]
fn h3_hardware_replacement_downgrades_exact_path_and_critical_grants_to_ask() {
    let bus = EventBus::new("bus-h3");
    bus.grants().set_policy_active(true);

    let agent = principal("/agents/ops");
    let std_s = reg_schema(&bus, "unit.std@1");
    let crit_s = SchemaName::parse("unit.crit@1").unwrap();
    bus.schemas()
        .register(Schema::new(crit_s.clone(), json!({})).with_safety(SafetyClass::Critical))
        .unwrap();

    let path = p("/zone/unit-1");
    let orig_tid = bus
        .paths()
        .register(path.clone(), vec![], vec![std_s.clone(), crit_s.clone()])
        .unwrap();

    // Grant 1: ExactPath grant (H3: defaults to follow_new = false!) on Standard schema.
    let exact_grant = Grant::new(
        agent.clone(),
        BusAction::Request,
        GrantTarget::ExactPath(path.clone()),
        SchemaPattern::Exact(std_s.clone()),
        GrantEffect::Allow,
        PrincipalId::root(),
    );
    assert!(!exact_grant.follow_new, "ExactPath grant must default follow_new = false");
    bus.grants().add_grant(exact_grant).unwrap();

    // Grant 2: PathGlob grant on Critical schema.
    bus.grants()
        .add_grant(Grant::new(
            agent.clone(),
            BusAction::Request,
            GrantTarget::PathGlob(pg("/zone/**")),
            SchemaPattern::Exact(crit_s.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    // Before replacement: both Allow!
    for (s, safety) in [(&std_s, SafetyClass::Standard), (&crit_s, SafetyClass::Critical)] {
        let dec = bus.grants().evaluate(&GrantCheck {
            principal: &agent,
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Request,
            thing_id: orig_tid,
            path: &path,
            schema: s,
            schema_ephemeral: false,
            schema_safety: safety,
            thing_mounted_at: bus.paths().mounted_at(orig_tid, &path),
            provenance: Provenance::from_origin(Origin::Adapter),
            hop_count: 1,
            now: Utc::now(),
        });
        assert!(matches!(dec, GrantDecision::Allow { .. }));
    }

    // Replace hardware -> mints new ThingId & refreshes mount timestamp!
    let repl = bus.paths().replace_hardware(&path).unwrap();
    assert_ne!(repl.new_id, orig_tid);

    // After replacement: BOTH ExactPath (Standard) AND PathGlob (Critical) MUST downgrade to Ask!
    for (s, safety) in [(&std_s, SafetyClass::Standard), (&crit_s, SafetyClass::Critical)] {
        let dec = bus.grants().evaluate(&GrantCheck {
            principal: &agent,
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Request,
            thing_id: repl.new_id,
            path: &path,
            schema: s,
            schema_ephemeral: false,
            schema_safety: safety,
            thing_mounted_at: bus.paths().mounted_at(repl.new_id, &path),
            provenance: Provenance::from_origin(Origin::Adapter),
            hop_count: 1,
            now: Utc::now(),
        });
        assert!(
            matches!(
                dec,
                GrantDecision::Ask {
                    reason: AskReason::NewThingOnProtectedGrant,
                    ..
                }
            ),
            "expected Ask after replace_hardware for {s}, got {dec:?}"
        );
    }
}

// ============================================================================
// H4: Reliable backpressure never loses events + emitter-scoped idempotency
// ============================================================================

#[tokio::test]
async fn h4_reliable_backpressure_surfaces_queue_full_preserves_retry_and_scopes_keys() {
    let bus = EventBus::new("bus-h4");
    let emitter_a = principal("/adapters/a");
    let emitter_b = principal("/adapters/b");
    let consumer = principal("/adapters/consumer");
    allow_all(&bus, &emitter_a);
    allow_all(&bus, &emitter_b);
    allow_all(&bus, &consumer);

    let ev_s = reg_schema(&bus, "ledger.entry@1");
    let tid = bus
        .paths()
        .register(p("/ledger/main"), vec![ev_s.clone()], vec![])
        .unwrap();

    // Reliable subscriber with capacity = 1.
    let sub = bus.subscribe(Route::new(
        consumer,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(ev_s.clone())),
        DeliveryClass::Reliable { capacity: 1 },
    ));

    // Fill queue with event 1.
    bus.emit(
        Event::fact(tid, p("/ledger/main"), ev_s.clone(), json!({"n": 1}), emitter_a.clone(), Origin::Adapter)
            .with_idempotency_key("shared-key"),
    )
    .unwrap();

    // Queue is now full -> event 2 MUST return QueueFull and MUST NOT poison idempotency key "key-2"!
    let full_err = bus.emit(
        Event::fact(tid, p("/ledger/main"), ev_s.clone(), json!({"n": 2}), emitter_a.clone(), Origin::Adapter)
            .with_idempotency_key("key-2"),
    );
    assert!(matches!(full_err, Err(CoreError::QueueFull(_))));

    // Drain event 1 and ack.
    let d1 = sub.try_recv().unwrap();
    assert_eq!(d1.event.payload["n"], 1);
    d1.ack.unwrap().ack();

    // Retry event 2 with the SAME idempotency key "key-2" -> MUST SUCCEED and be delivered!
    bus.emit(
        Event::fact(tid, p("/ledger/main"), ev_s.clone(), json!({"n": 2}), emitter_a.clone(), Origin::Adapter)
            .with_idempotency_key("key-2"),
    )
    .unwrap();
    let d2 = sub.try_recv().expect("retried event 2 must not be deduplicated away");
    assert_eq!(d2.event.payload["n"], 2);
    d2.ack.unwrap().ack();

    // Duplicate retry of already-enqueued "key-2" from emitter_a -> deduplicated!
    bus.emit(
        Event::fact(tid, p("/ledger/main"), ev_s.clone(), json!({"n": 2, "dup": true}), emitter_a, Origin::Adapter)
            .with_idempotency_key("key-2"),
    )
    .unwrap();
    assert!(sub.try_recv().is_none());

    // Emitter B using the SAME key "shared-key" -> NOT deduplicated (keys are emitter-scoped)!
    bus.emit(
        Event::fact(tid, p("/ledger/main"), ev_s, json!({"n": 99}), emitter_b, Origin::Adapter)
            .with_idempotency_key("shared-key"),
    )
    .unwrap();
    let d_b = sub.try_recv().expect("different emitter must have independent idempotency scope");
    assert_eq!(d_b.event.payload["n"], 99);
    d_b.ack.unwrap().ack();
}

// ============================================================================
// H5: Unbounded deadline u64::MAX zero panic + RAII drop guards + per-principal caps
// ============================================================================

#[tokio::test]
async fn h5_huge_deadline_no_panic_and_dropped_futures_cleanup_pending_entries() {
    let bus = EventBus::new("bus-h5");
    bus.grants().set_policy_active(true);

    let caller = principal("/users/caller");
    let silent = principal("/adapters/silent");
    allow_all(&bus, &silent);

    let ask_s = reg_schema(&bus, "op.ask@1");
    let direct_s = reg_schema(&bus, "op.direct@1");
    let tid = bus
        .paths()
        .register(p("/ops/x"), vec![], vec![ask_s.clone(), direct_s.clone()])
        .unwrap();

    bus.grants()
        .add_grant(Grant::new(
            caller.clone(),
            BusAction::Request,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(ask_s.clone()),
            GrantEffect::Ask,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            caller.clone(),
            BusAction::Request,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(direct_s.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let _silent_sub = bus.subscribe(Route::new(
        silent,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(direct_s.clone())),
        DeliveryClass::Latest { capacity: 128 },
    ));

    // 1. Huge deadline u64::MAX on suspended Ask -> zero panic! Dropping future cleans pending_asks!
    {
        let bus_c = Arc::clone(&bus);
        let fut = bus_c.request(Event::request(
            tid,
            p("/ops/x"),
            ask_s,
            json!({}),
            u64::MAX,
            caller.clone(),
            Origin::Human,
        ));
        let _ = tokio::time::timeout(Duration::from_millis(20), fut).await;
    }
    assert_eq!(
        bus.pending_ask_count(),
        0,
        "dropped Ask future must immediately clean up pending_asks via RAII guard"
    );

    // 2. Huge deadline u64::MAX on awaiting Response -> zero panic! Dropping future cleans pending_requests!
    {
        let bus_c = Arc::clone(&bus);
        let fut = bus_c.request(Event::request(
            tid,
            p("/ops/x"),
            direct_s.clone(),
            json!({}),
            u64::MAX,
            caller.clone(),
            Origin::Human,
        ));
        let _ = tokio::time::timeout(Duration::from_millis(20), fut).await;
    }
    assert_eq!(
        bus.pending_request_count(),
        0,
        "dropped Request future must immediately clean up pending_requests via RAII guard"
    );

    // 3. Per-principal pending request cap enforced -> ResourceExhausted!
    let mut handles = Vec::new();
    for _ in 0..MAX_PENDING_REQUESTS_PER_PRINCIPAL {
        let bus_c = Arc::clone(&bus);
        let caller_c = caller.clone();
        let direct_c = direct_s.clone();
        handles.push(tokio::spawn(async move {
            let _ = bus_c
                .request(Event::request(
                    tid,
                    p("/ops/x"),
                    direct_c,
                    json!({}),
                    5_000,
                    caller_c,
                    Origin::Human,
                ))
                .await;
        }));
    }
    while bus.pending_request_count() < MAX_PENDING_REQUESTS_PER_PRINCIPAL {
        tokio::task::yield_now().await;
    }
    let overflow = bus
        .request(Event::request(
            tid,
            p("/ops/x"),
            direct_s,
            json!({}),
            5_000,
            caller,
            Origin::Human,
        ))
        .await;
    assert!(matches!(overflow, Err(CoreError::ResourceExhausted(_))));

    for h in handles {
        h.abort();
        let _ = h.await;
    }
    assert_eq!(bus.pending_request_count(), 0);
}

// ============================================================================
// M1: Constraint combination across ALL matching grants + RateLimit::tighten burst clamp
// ============================================================================

#[tokio::test]
async fn m1_constraints_combine_across_all_matching_grants_and_rate_limit_clamps_burst() {
    let bus = EventBus::new("bus-m1");
    let llm = principal("/agents/constrained");
    let owner = principal("/adapters/owner");
    allow_all(&bus, &owner);
    bus.grants()
        .register_principal(llm.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);

    let cmd = reg_schema(&bus, "op.go@1");
    let ack = reg_schema(&bus, "op.ok@1");
    let tid = bus
        .paths()
        .register(p("/zone/item-1"), vec![], vec![cmd.clone()])
        .unwrap();

    // Broad grant on /zone/** sets deny_tainted_llm = true, max_hops = 3, max_rate = 1/5000ms.
    bus.grants()
        .add_grant(
            Grant::new(
                llm.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(pg("/zone/**")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                deny_tainted_llm: true,
                max_hops: Some(3),
                max_rate: Some(RateLimit {
                    max_events: 1,
                    window_ms: 5_000,
                    cooldown_ms: None,
                }),
                expires_at: None,
            }),
        )
        .unwrap();

    // Narrower Thing-pinned grant has NO constraints — MUST NOT drop broad grant's restrictions!
    bus.grants()
        .add_grant(Grant::new(
            llm.clone(),
            BusAction::Request,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(cmd.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            llm.clone(),
            BusAction::Receive,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(ack.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    // 1. Tainted LLM STILL blocked despite unconstrained narrower Thing grant!
    let dec_tainted = bus.grants().evaluate(&GrantCheck {
        principal: &llm,
        subscriber_class: SubscriberClass::Agent,
        action: BusAction::Request,
        thing_id: tid,
        path: &p("/zone/item-1"),
        schema: &cmd,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Standard,
        thing_mounted_at: bus.paths().mounted_at(tid, &p("/zone/item-1")),
        provenance: Provenance {
            origin: Origin::LlmDerived,
            tainted_by_external: true,
            llm_derived: true,
        },
        hop_count: 2,
        now: Utc::now(),
    });
    assert!(matches!(
        dec_tainted,
        GrantDecision::Deny(DenyReason::TaintedLlmBlocked { .. })
    ));

    // 2. max_hops STILL enforced despite unconstrained narrower Thing grant!
    let dec_hops = bus.grants().evaluate(&GrantCheck {
        principal: &llm,
        subscriber_class: SubscriberClass::Agent,
        action: BusAction::Request,
        thing_id: tid,
        path: &p("/zone/item-1"),
        schema: &cmd,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Standard,
        thing_mounted_at: bus.paths().mounted_at(tid, &p("/zone/item-1")),
        provenance: Provenance::from_origin(Origin::LlmDerived),
        hop_count: 4,
        now: Utc::now(),
    });
    assert!(matches!(
        dec_hops,
        GrantDecision::Deny(DenyReason::MaxHopsExceeded { max_hops: 3, .. })
    ));

    // 3. Broad rate limit STILL enforced on requests matching narrower Thing grant!
    let owner_sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(cmd.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let bus_bg = Arc::clone(&bus);
    tokio::spawn(async move {
        while let Some(d) = owner_sub.recv().await {
            let _ = bus_bg.emit(Event::response_to(
                &d.event,
                ack.clone(),
                json!({"ok": true}),
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });

    let r1 = bus
        .request(
            Event::request(tid, p("/zone/item-1"), cmd.clone(), json!({}), 1_000, llm.clone(), Origin::LlmDerived)
                .with_causality(Causality::with_hops(2)),
        )
        .await
        .unwrap();
    assert!(matches!(r1.kind, EventKind::Response { .. }));

    let r2 = bus
        .request(
            Event::request(tid, p("/zone/item-1"), cmd, json!({}), 1_000, llm, Origin::LlmDerived)
                .with_causality(Causality::with_hops(2)),
        )
        .await
        .unwrap();
    assert!(matches!(
        r2.kind,
        EventKind::Rejection {
            reason: RejectionReason::RateLimited { .. },
            ..
        }
    ));

    // 4. RateLimit::tighten clamps burst size (never picks larger burst)!
    let tightened = RateLimit::tighten(
        Some(RateLimit {
            max_events: 1,
            window_ms: 1_000,
            cooldown_ms: None,
        }),
        Some(RateLimit {
            max_events: 100,
            window_ms: 200_000,
            cooldown_ms: Some(500),
        }),
    )
    .unwrap();
    assert_eq!(tightened.max_events, 1);
    assert_eq!(tightened.window_ms, 2_000);
    assert_eq!(tightened.cooldown_ms, Some(500));
}

// ============================================================================
// M2: policy_active starts false + AdapterContext grant-mutation API
// ============================================================================

#[tokio::test]
async fn m2_policy_starts_inactive_and_adapter_context_derives_issued_by() {
    let bus = EventBus::new("bus-m2");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // 1. Fresh EventBus starts fail-closed (policy_active == false)!
    assert!(!bus.grants().is_policy_active());
    let worker = principal("/agents/worker");
    let op = reg_schema(&bus, "m2.op@1");
    let tid = bus.paths().register(p("/m2/item"), vec![], vec![op.clone()]).unwrap();
    bus.grants()
        .add_grant(Grant::new(
            worker.clone(),
            BusAction::Request,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(op.clone()),
            GrantEffect::Ask,
            PrincipalId::root(),
        ))
        .unwrap();
    let closed = bus.grants().evaluate(&GrantCheck {
        principal: &worker,
        subscriber_class: SubscriberClass::Standard,
        action: BusAction::Request,
        thing_id: tid,
        path: &p("/m2/item"),
        schema: &op,
        schema_ephemeral: false,
        schema_safety: SafetyClass::Standard,
        thing_mounted_at: bus.paths().mounted_at(tid, &p("/m2/item")),
        provenance: Provenance::from_origin(Origin::Adapter),
        hop_count: 1,
        now: Utc::now(),
    });
    assert_eq!(closed, GrantDecision::Deny(DenyReason::PolicyUnavailable));

    // 2. Regular (non-policy) adapter cannot call ctx.add_grant!
    let (tx1, rx1) = oneshot::channel();
    let regular_p = principal("/adapters/regular");
    supervisor
        .start_root_adapter(Arc::new(ContextCaptureAdapter {
            manifest: AdapterManifest {
                name: "regular".to_string(),
                version: "0.1.0".to_string(),
                principal: regular_p,
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: p("/adapters/regular"),
                is_policy_adapter: false,
                schemas_emitted: vec![],
                schemas_accepted: vec![],
                bus_grants: vec![],
                sandbox: vec![],
            },
            tx: parking_lot::Mutex::new(Some(tx1)),
        }))
        .unwrap();
    let reg_ctx = rx1.await.unwrap();
    assert!(matches!(
        reg_ctx.add_grant(Grant::new(
            worker.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(), // forged issued_by!
        )),
        Err(CoreError::Denied(_))
    ));

    // 3. Policy adapter registers -> policy_active becomes true; ctx.add_grant derives issued_by
    //    strictly from policy adapter principal (cannot forge root to self-elevate)!
    let (tx2, rx2) = oneshot::channel();
    let policy_p = principal("/adapters/policy");
    supervisor
        .start_root_adapter(Arc::new(ContextCaptureAdapter {
            manifest: AdapterManifest {
                name: "policy".to_string(),
                version: "0.1.0".to_string(),
                principal: policy_p.clone(),
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: p("/adapters/policy"),
                is_policy_adapter: true,
                schemas_emitted: vec![],
                schemas_accepted: vec![],
                bus_grants: vec![],
                sandbox: vec![],
            },
            tx: parking_lot::Mutex::new(Some(tx2)),
        }))
        .unwrap();
    let policy_ctx = rx2.await.unwrap();
    assert!(bus.grants().is_policy_active());

    // Self-elevation attempt with forged issued_by = root MUST still fail!
    assert!(matches!(
        policy_ctx.add_grant(Grant::new(
            policy_p.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(), // forged!
        )),
        Err(CoreError::PolicySelfElevation(_))
    ));

    // Legitimate grant to worker via policy_ctx stamps issued_by == policy_p!
    let gid = policy_ctx
        .add_grant(Grant::new(
            worker.clone(),
            BusAction::Receive,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(op),
            GrantEffect::Allow,
            PrincipalId::root(), // overwritten by ctx!
        ))
        .unwrap();
    let stored = bus
        .grants()
        .list_for_principal(&worker)
        .into_iter()
        .find(|g| g.id == gid)
        .unwrap();
    assert_eq!(stored.issued_by, policy_p);

    supervisor.shutdown_all();
}

// ============================================================================
// M3: Bus-enforced hop_count & preserved visited_buses across caused_by_event
// ============================================================================

#[tokio::test]
async fn m3_bus_derives_hop_count_from_parent_and_preserves_visited_buses() {
    let bus_a = EventBus::new("bus-a");
    let bus_b = EventBus::new("bus-b");
    let actor = principal("/adapters/looper");
    allow_all(&bus_a, &actor);
    allow_all(&bus_b, &actor);

    let ping_a = reg_schema(&bus_a, "ping@1");
    let ping_b = reg_schema(&bus_b, "ping@1");
    let tid_a = bus_a.paths().register(p("/loop/a"), vec![], vec![]).unwrap();
    let tid_b = bus_b.paths().register(p("/loop/b"), vec![], vec![]).unwrap();

    let sub_a = bus_a.subscribe(Route::new(
        actor.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid_a), SchemaPattern::Exact(ping_a.clone())),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // 1. Emit ev1 with hop_count = 2 -> bus_a records remaining_hop_count = 1.
    let ev1 = Event::fact(tid_a, p("/loop/a"), ping_a.clone(), json!({"n": 1}), actor.clone(), Origin::Adapter)
        .with_causality(Causality::with_hops(2));
    let ev1_id = bus_a.emit(ev1).unwrap();
    let d1 = sub_a.try_recv().unwrap();
    assert_eq!(d1.event.causality.hop_count, 1);

    // Rogue adapter emits ev2 with caused_by = ev1_id, trying to RESET hop_count to 16!
    let mut ev2 = Event::fact(tid_a, p("/loop/a"), ping_a.clone(), json!({"n": 2}), actor.clone(), Origin::Adapter);
    ev2.causality.caused_by = Some(ev1_id);
    ev2.causality.hop_count = 16; // malicious reset attempt!
    let ev2_id = bus_a.emit(ev2).unwrap();
    let d2 = sub_a.try_recv().unwrap();
    assert_eq!(
        d2.event.causality.hop_count, 0,
        "bus must clamp ev2 to parent.remaining_hop_count (1) and dispatch with 0"
    );

    // Rogue adapter emits ev3 with caused_by = ev2_id, trying to RESET hop_count to 16 -> LoopDetected!
    let mut ev3 = Event::fact(tid_a, p("/loop/a"), ping_a.clone(), json!({"n": 3}), actor.clone(), Origin::Adapter);
    ev3.causality.caused_by = Some(ev2_id);
    ev3.causality.hop_count = 16;
    assert!(matches!(bus_a.emit(ev3), Err(CoreError::LoopDetected(_))));

    // 2. Federation loop: d1 from bus_a ([bus-a]) -> derived on bus_b -> visited_buses preserves [bus-a, bus-b] ->
    //    returning to bus_a MUST be rejected with LoopDetected!
    let sub_b = bus_b.subscribe(Route::new(
        actor.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid_b), SchemaPattern::Exact(ping_b.clone())),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let mut fed_to_b = Event::derived_from(
        &d1.event,
        tid_b,
        p("/loop/b"),
        ping_b,
        json!({"hop": "b"}),
        EventKind::Fact,
        actor.clone(),
        Origin::Adapter,
    );
    fed_to_b.causality.hop_count = 5;
    assert!(fed_to_b.causality.visited_buses.contains(&BusId::new("bus-a")));
    bus_b.emit(fed_to_b).unwrap();

    let d_from_b = sub_b.try_recv().unwrap();
    assert!(d_from_b.event.causality.visited_buses.contains(&BusId::new("bus-a")));
    assert!(d_from_b.event.causality.visited_buses.contains(&BusId::new("bus-b")));

    let returned_to_a = Event::derived_from(
        &d_from_b.event,
        tid_a,
        p("/loop/a"),
        ping_a,
        json!({"hop": "back-to-a"}),
        EventKind::Fact,
        actor,
        Origin::Adapter,
    );
    assert!(
        matches!(bus_a.emit(returned_to_a), Err(CoreError::LoopDetected(_))),
        "derived event preserving visited_buses must trigger LoopDetected when returning to bus-a"
    );
}

// ============================================================================
// M4: NoRoute not masked by Storage / Observer recorder on /**
// ============================================================================

#[tokio::test]
async fn m4_storage_and_observer_recorders_do_not_mask_no_route() {
    let bus = EventBus::new("bus-m4");
    let caller = principal("/users/caller");
    let recorder = principal("/adapters/recorder");
    let dashboard = principal("/adapters/dashboard");
    allow_all(&bus, &caller);
    allow_all(&bus, &recorder);
    allow_all(&bus, &dashboard);

    bus.grants().register_principal(
        recorder.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Storage,
    );

    let cmd = reg_schema(&bus, "svc.cmd@1");
    let tid = bus.paths().register(p("/svc/x"), vec![], vec![cmd.clone()]).unwrap();

    // Attach a Storage recorder on /** AND an explicit Observer on /**.
    let _storage_sub = bus.subscribe(Route::new(
        recorder,
        SubscriberClass::Storage,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let _observer_sub = bus.subscribe(Route::observer(
        dashboard,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // Request with a long deadline MUST return immediate NoRoute (NOT Timeout)!
    let res = tokio::time::timeout(
        Duration::from_millis(500),
        bus.request(Event::request(
            tid,
            p("/svc/x"),
            cmd,
            json!({}),
            5_000,
            caller,
            Origin::Human,
        )),
    )
    .await
    .expect("NoRoute must return immediately without waiting for 5s timeout")
    .unwrap();

    assert!(matches!(
        res.kind,
        EventKind::Rejection {
            reason: RejectionReason::NoRoute,
            ..
        }
    ));
}

// ============================================================================
// M5: Re-check grants after Ask approval catches revocation during wait
// ============================================================================

#[tokio::test]
async fn m5_ask_recheck_catches_grant_revoked_during_wait() {
    let bus = EventBus::new("bus-m5");
    bus.grants().set_policy_active(true);

    let root = PrincipalId::root();
    let agent = principal("/agents/waiter");
    let owner = principal("/adapters/owner");
    allow_all(&bus, &root);
    allow_all(&bus, &owner);
    bus.grants()
        .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);

    let cmd = reg_schema(&bus, "m5.op@1");
    let tid = bus.paths().register(p("/m5/unit"), vec![], vec![cmd.clone()]).unwrap();

    let ask_grant_id = bus
        .grants()
        .add_grant(Grant::new(
            agent.clone(),
            BusAction::Request,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(cmd.clone()),
            GrantEffect::Ask,
            root.clone(),
        ))
        .unwrap();

    let owner_sub = bus.subscribe(Route::new(
        owner,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(cmd.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let ask_sub = bus.subscribe(Route::new(
        root.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        ),
        DeliveryClass::Latest { capacity: 8 },
    ));

    let bus_req = Arc::clone(&bus);
    let req_handle = tokio::spawn(async move {
        bus_req
            .request(Event::request(
                tid,
                p("/m5/unit"),
                cmd,
                json!({"run": true}),
                3_000,
                agent,
                Origin::LlmDerived,
            ))
            .await
            .unwrap()
    });

    let ask_ev = tokio::time::timeout(Duration::from_secs(1), ask_sub.recv())
        .await
        .unwrap()
        .unwrap();
    let ask: GrantAskPayload = serde_json::from_value(ask_ev.event.payload).unwrap();

    // Revoke the agent's Ask grant WHILE it is suspended waiting for approval!
    bus.grants().revoke_grant(ask_grant_id, &root).unwrap();

    // Human approves the pending Ask -> bus MUST re-evaluate and reject!
    bus.submit_approval(
        &root,
        GrantApprovalPayload {
            approval_id: ask.approval_id,
            correlation_id: ask.correlation_id,
            payload_hash: ask.payload_hash,
            expires_at: ask.expires_at,
            approved: true,
            reason: None,
        },
    )
    .unwrap();

    let outcome = req_handle.await.unwrap();
    assert!(matches!(
        outcome.kind,
        EventKind::Rejection {
            reason: RejectionReason::Denied { .. },
            ..
        }
    ));
    assert!(
        owner_sub.try_recv().is_none(),
        "revoked request must NEVER be dispatched to owner after approval"
    );
}

// ============================================================================
// M6: LocalOnly CIDR validation rejects 0.0.0.0/0 and public CIDRs
// ============================================================================

#[test]
fn m6_local_only_cidr_validation_rejects_public_and_wildcard_cidrs() {
    let base = AdapterManifest {
        name: "cidr-test".to_string(),
        version: "0.1.0".to_string(),
        principal: principal("/adapters/cidr-test"),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: p("/adapters/cidr-test"),
        is_policy_adapter: false,
        schemas_emitted: vec![],
        schemas_accepted: vec![],
        bus_grants: vec![],
        sandbox: vec![],
    };

    // Forbidden with DirectLocalOnly: 0.0.0.0/0, ::/0, public IP, supernet crossing RFC1918, garbage.
    for bad_cidr in ["0.0.0.0/0", "::/0", "8.8.8.8/32", "10.0.0.0/7", "192.168.0.0/15", "not-a-cidr"] {
        let m_direct = AdapterManifest {
            sandbox: vec![
                SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                    handle: "secret://local_key".to_string(),
                }),
                SandboxCapability::Egress(EgressRule::LocalOnly {
                    cidrs: vec![bad_cidr.to_string()],
                }),
            ],
            ..base.clone()
        };
        assert!(
            matches!(
                m_direct.validate(),
                Err(ManifestError::ExfiltrationTriangleViolation { .. })
            ),
            "DirectLocalOnly + LocalOnly({bad_cidr}) must fail with ExfiltrationTriangleViolation"
        );

        let m_only = AdapterManifest {
            sandbox: vec![SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec![bad_cidr.to_string()],
            })],
            ..base.clone()
        };
        assert!(
            matches!(m_only.validate(), Err(ManifestError::Invalid(_))),
            "LocalOnly({bad_cidr}) must fail validation even without DirectLocalOnly"
        );
    }

    // Allowed strictly private/local CIDRs with DirectLocalOnly!
    for good_cidr in [
        "127.0.0.1/32",
        "10.1.2.0/24",
        "172.16.10.0/24",
        "192.168.1.0/24",
        "169.254.1.0/24",
        "::1/128",
        "fd00:1234::/48",
        "fe80::/64",
    ] {
        let m_ok = AdapterManifest {
            sandbox: vec![
                SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                    handle: "secret://local_key".to_string(),
                }),
                SandboxCapability::Egress(EgressRule::LocalOnly {
                    cidrs: vec![good_cidr.to_string()],
                }),
            ],
            ..base.clone()
        };
        assert!(
            m_ok.validate().is_ok(),
            "strictly local CIDR {good_cidr} must be accepted"
        );
    }
}

// ============================================================================
// M8: Token scope enforcement + constant-time HMAC + OS CSPRNG key uniqueness
// ============================================================================

#[tokio::test]
async fn m8_stream_capability_token_enforces_target_and_schema_scope_and_crypto() {
    let bus = EventBus::new("bus-m8");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let client = principal("/users/scoped");
    allow_all(&bus, &client);

    let allowed_s = reg_schema(&bus, "reading@1");
    let other_s = reg_schema(&bus, "admin.op@1");
    let pub_tid = bus
        .paths()
        .register(p("/public/a"), vec![allowed_s.clone()], vec![])
        .unwrap();
    let priv_tid = bus
        .paths()
        .register(p("/private/b"), vec![allowed_s.clone(), other_s.clone()], vec![])
        .unwrap();

    // Principal holds allow_all, but token is strictly scoped to /public/** and reading@1!
    let scoped_tok = bus
        .grants()
        .mint_stream_token(
            &client,
            GrantTarget::PathGlob(pg("/public/**")),
            SchemaPattern::Exact(allowed_s.clone()),
            300,
        )
        .unwrap();

    // Direct verify_stream_token_for checks scope!
    assert!(bus
        .grants()
        .verify_stream_token_for(&scoped_tok, pub_tid, &p("/public/a"), &allowed_s)
        .is_ok());
    assert!(matches!(
        bus.grants()
            .verify_stream_token_for(&scoped_tok, priv_tid, &p("/private/b"), &allowed_s),
        Err(CoreError::Denied(_))
    ));
    assert!(matches!(
        bus.grants()
            .verify_stream_token_for(&scoped_tok, pub_tid, &p("/public/a"), &other_s),
        Err(CoreError::Denied(_))
    ));

    // Session opened via AdapterContext enforces token scope on emit, subscribe, list_paths, list_schemas!
    let (tx, rx) = oneshot::channel();
    supervisor
        .start_root_adapter(Arc::new(ContextCaptureAdapter {
            manifest: AdapterManifest {
                name: "gw".to_string(),
                version: "0.1.0".to_string(),
                principal: principal("/adapters/gw"),
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: p("/adapters/gw"),
                is_policy_adapter: false,
                schemas_emitted: vec![],
                schemas_accepted: vec![],
                bus_grants: vec![],
                sandbox: vec![],
            },
            tx: parking_lot::Mutex::new(Some(tx)),
        }))
        .unwrap();
    let gw_ctx = rx.await.unwrap();
    let session = gw_ctx.open_session(&scoped_tok).unwrap();

    // Out-of-scope emit -> Denied!
    assert!(matches!(
        session.emit(Event::fact(
            priv_tid,
            p("/private/b"),
            allowed_s.clone(),
            json!({}),
            client.clone(),
            Origin::Human,
        )),
        Err(CoreError::Denied(_))
    ));
    // Out-of-scope schema on in-scope path -> Denied!
    assert!(matches!(
        session.emit(Event::fact(
            pub_tid,
            p("/public/a"),
            other_s,
            json!({}),
            client.clone(),
            Origin::Human,
        )),
        Err(CoreError::Denied(_))
    ));
    // Out-of-scope subscribe -> Denied!
    assert!(matches!(
        session.subscribe(
            RouteFilter::new(GrantTarget::PathGlob(pg("/private/**")), SchemaPattern::Exact(allowed_s.clone())),
            DeliveryClass::Latest { capacity: 8 },
        ),
        Err(CoreError::Denied(_))
    ));
    // In-scope emit & subscribe -> OK!
    assert!(session
        .emit(Event::fact(
            pub_tid,
            p("/public/a"),
            allowed_s.clone(),
            json!({"ok": true}),
            client,
            Origin::Human,
        ))
        .is_ok());
    assert!(session
        .subscribe(
            RouteFilter::new(GrantTarget::PathGlob(pg("/public/**")), SchemaPattern::Exact(allowed_s)),
            DeliveryClass::Latest { capacity: 8 },
        )
        .is_ok());

    // Tampered signature rejected!
    let mut tampered = scoped_tok.clone();
    tampered.signature = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
    assert!(matches!(
        bus.grants().verify_stream_token(&tampered),
        Err(CoreError::InvalidToken(_))
    ));

    // Separate GrantTable instances generate distinct CSPRNG HMAC keys.
    let other_table = GrantTable::new();
    assert!(matches!(
        other_table.verify_stream_token(&scoped_tok),
        Err(CoreError::InvalidToken(_))
    ));

    supervisor.shutdown_all();
}

// ============================================================================
// M9: Stopping an adapter revokes its grants and bumps its GrantEpoch
// ============================================================================

#[tokio::test]
async fn m9_stopping_adapter_revokes_grants_and_invalidates_tokens() {
    let bus = EventBus::new("bus-m9");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let root = PrincipalId::root();

    let adapter_p = principal("/adapters/temp");
    let reading_s = reg_schema(&bus, "temp.reading@1");
    let tid = bus
        .paths()
        .register(p("/temp/node-1"), vec![reading_s.clone()], vec![])
        .unwrap();

    let adapter = Arc::new(IdleAdapter {
        manifest: AdapterManifest {
            name: "temp".to_string(),
            version: "0.1.0".to_string(),
            principal: adapter_p.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/temp"),
            is_policy_adapter: false,
            schemas_emitted: vec![reading_s.clone()],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                adapter_p.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(pg("/temp/**")),
                SchemaPattern::Exact(reading_s.clone()),
                GrantEffect::Allow,
                root,
            )],
            sandbox: vec![],
        },
    });

    supervisor.start_root_adapter(adapter).unwrap();
    let tok = bus
        .grants()
        .mint_stream_token(
            &adapter_p,
            GrantTarget::PathGlob(pg("/temp/**")),
            SchemaPattern::Any,
            300,
        )
        .unwrap();
    let epoch_before = bus.grants().current_epoch(&adapter_p);
    assert!(!bus.grants().list_for_principal(&adapter_p).is_empty());
    assert!(bus.grants().verify_stream_token(&tok).is_ok());

    // Stop the adapter -> grants MUST be removed & epoch bumped!
    assert!(supervisor.stop_adapter(&adapter_p));
    assert!(bus.grants().list_for_principal(&adapter_p).is_empty());
    assert!(bus.grants().current_epoch(&adapter_p) > epoch_before);
    assert!(matches!(
        bus.grants().verify_stream_token(&tok),
        Err(CoreError::InvalidToken(_))
    ));
    assert!(matches!(
        bus.emit(Event::fact(
            tid,
            p("/temp/node-1"),
            reading_s,
            json!({}),
            adapter_p,
            Origin::Adapter,
        )),
        Err(CoreError::Denied(_))
    ));
}
