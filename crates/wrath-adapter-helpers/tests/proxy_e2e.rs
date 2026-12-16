//! End-to-end tests for virtual Proxy helpers through a real `wrath-core` bus.
//!
//! Covers:
//! 1. Switch proxy mirroring, causal chaining, `switch.toggle.request@1` forwarding via
//!    `request_for_caller`, non-root caller identity preservation, no permission laundering,
//!    and assistant-taint refusal on Critical proxied `lock@1`.
//! 2. Calibrated `Linear` sensor proxy (`temperature@1`) and `Invert` boolean proxy (`contact@1`
//!    and `switch@1`), plus parse-time rejection of illegal transforms.
//! 3. Automatic `availability@1` failover from primary to fallback and recovery back to primary,
//!    plus both-down availability reporting.
//! 4. Startup cycle rejection (`A -> A`, `A -> B -> A`, proxy-in-group cycle) and live repointing
//!    via `helper.proxy.repoint@1` (including refusal of live repoints that would create a cycle).
//! 5. Read-only proxy emitting Facts while refusing all Requests.

mod common;

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use wrath_adapter_helpers::groups::{GroupConfig, GroupKind, GroupMember};
use wrath_adapter_helpers::proxy::{ProxyConfig, ProxyTransform};
use wrath_adapter_helpers::schemas::{helper_proxy_repoint, switch_toggle_request};
use wrath_adapter_helpers::{HelpersConfig, HelpersError};
use wrath_adapter_sdk::schemas::{
    availability, contact, cover, lock, switch, temperature,
};
use wrath_adapter_sdk::{AdapterApp, HandlerResponse, RequestContext, SdkResult, TestHarness};
use wrath_core::{
    BusAction, CriticalRule, Event, EventKind, Grant, GrantConstraints, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Provenance, RejectionReason,
    SafetyClass, SchemaName, SchemaPattern, SubscriberClass,
};

const QUIET: Duration = Duration::from_millis(250);

/// Recorded request including the authenticated `emitter` principal seen by the target adapter.
#[derive(Debug, Clone)]
struct TargetRequest {
    path: String,
    schema: String,
    payload: Value,
    emitter: PrincipalId,
    trace_id: String,
}

type RecordedRequests = std::sync::mpsc::Receiver<TargetRequest>;

/// Builds a stub adapter owning `things` that handles `switch@1` and `lock@1` Requests,
/// records the caller principal, and optionally echoes state Facts (controlled by `echo_fact`).
fn target_stub(
    name: &str,
    prefix: &str,
    things: &[&str],
    schemas_emitted: Vec<SchemaName>,
    schemas_accepted: Vec<SchemaName>,
    echo_fact: bool,
) -> SdkResult<(Arc<AdapterApp>, RecordedRequests, PrincipalId)> {
    let principal = PrincipalId::new(format!("/adapters/{name}"))?;
    let (record, recorded) = std::sync::mpsc::sync_channel(16);

    let mut builder = AdapterApp::builder(name, prefix)?
        .egress_none()
        .register_schemas([
            wrath_adapter_sdk::schemas::switch_schema(),
            wrath_adapter_sdk::schemas::brightness_schema(),
            wrath_adapter_sdk::schemas::temperature_schema(),
            wrath_adapter_sdk::schemas::contact_schema(),
            wrath_adapter_sdk::schemas::availability_schema(),
            wrath_adapter_sdk::schemas::lock_schema(),
            wrath_adapter_sdk::schemas::cover_schema(),
        ]);

    for path in things {
        builder = builder.mount_thing(path, schemas_emitted.clone(), schemas_accepted.clone())?;
        for schema in &schemas_accepted {
            let rec = record.clone();
            let schema_clone = schema.clone();
            builder = builder.on_request_json(
                path,
                SchemaPattern::Exact(schema.clone()),
                move |req: RequestContext<()>| {
                    let rec = rec.clone();
                    let schema_clone = schema_clone.clone();
                    async move {
                        let payload = req.payload().clone();
                        rec.try_send(TargetRequest {
                            path: req.path().as_str().to_owned(),
                            schema: req.schema().as_str().to_owned(),
                            payload: payload.clone(),
                            emitter: req.emitter().clone(),
                            trace_id: req.trace_id().to_string(),
                        }).expect("stub recording capacity");
                        if echo_fact {
                            req.emit_fact_caused_by(schema_clone, payload.clone())?;
                        }
                        Ok(HandlerResponse::json(payload))
                    }
                },
            )?;
        }
    }

    Ok((Arc::new(builder.build()?), recorded, principal))
}

fn grant_principal(
    harness: &TestHarness,
    principal: &PrincipalId,
    action: BusAction,
    path: &str,
    schema: SchemaName,
    deny_tainted_llm: bool,
) {
    let grant = Grant::new(
        principal.clone(),
        action,
        GrantTarget::PathGlob(PathGlob::new(path).expect("valid glob")),
        SchemaPattern::Exact(schema),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_constraints(GrantConstraints {
        deny_tainted_llm,
        ..Default::default()
    });
    harness.grant(grant).expect("grant installs");
}

// ---------------------------------------------------------------------------
// 1. Parse, don't validate (transform & config rules)
// ---------------------------------------------------------------------------

#[test]
fn parse_rejects_illegal_transforms_and_invalid_configs() {
    // Invert rejected on numeric sensor and critical/protected traits.
    for bad_trait in [
        "temperature@1",
        "humidity@1",
        "power@1",
        "illuminance@1",
        "lock@1",
        "cover@1",
        "blind@1",
        "valve@1",
        "security_system@1",
        "brightness@1",
    ] {
        let cfg = ProxyConfig::new("/helpers/p", "/devices/d", [bad_trait])
            .with_transform(ProxyTransform::Invert);
        assert!(
            cfg.parse().is_err(),
            "Invert must be rejected at parse time on {bad_trait}"
        );
    }

    // Linear rejected on booleans, critical/protected, and non-numeric traits.
    for bad_trait in [
        "switch@1",
        "contact@1",
        "motion@1",
        "occupancy@1",
        "lock@1",
        "cover@1",
        "blind@1",
        "valve@1",
        "security_system@1",
        "brightness@1",
    ] {
        let cfg = ProxyConfig::new("/helpers/p", "/devices/d", [bad_trait])
            .with_transform(ProxyTransform::Linear {
                scale: 1.0,
                offset: -0.5,
            });
        assert!(
            cfg.parse().is_err(),
            "Linear must be rejected at parse time on {bad_trait}"
        );
    }

    // Linear requires finite non-zero scale and finite offset.
    for (scale, offset) in [
        (0.0, 0.0),
        (f64::NAN, 0.0),
        (f64::INFINITY, 0.0),
        (f64::NEG_INFINITY, 0.0),
        (1.0, f64::NAN),
        (1.0, f64::INFINITY),
    ] {
        let cfg = ProxyConfig::new("/helpers/p", "/devices/d", ["temperature@1"])
            .with_transform(ProxyTransform::Linear { scale, offset });
        assert!(
            cfg.parse().is_err(),
            "Linear ({scale}, {offset}) must be rejected"
        );
    }

    // Empty traits and unknown traits rejected.
    assert!(ProxyConfig::new("/helpers/p", "/devices/d", Vec::<String>::new())
        .parse()
        .is_err());
    assert!(ProxyConfig::new("/helpers/p", "/devices/d", ["not_a_schema"])
        .parse()
        .is_err());
    assert!(ProxyConfig::new("/helpers/p", "/devices/d", ["made.up@1"])
        .parse()
        .is_err());

    // Valid boolean Invert and numeric Linear parse cleanly.
    assert!(ProxyConfig::new("/helpers/p", "/devices/d", ["contact@1"])
        .with_transform(ProxyTransform::Invert)
        .parse()
        .is_ok());
    assert!(
        ProxyConfig::new("/helpers/p", "/devices/d", ["temperature@1"])
            .with_transform(ProxyTransform::Linear {
                scale: 1.0,
                offset: -0.5,
            })
            .parse()
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// 2. Switch proxy: mirroring, toggle forwarding, caller identity & no laundering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn switch_proxy_mirrors_state_and_forwards_toggle_preserving_caller_identity() {
    let harness = TestHarness::new();
    let real_lamp = "/devices/real_lamp";
    let proxy_lamp = "/helpers/desk_lamp";

    let (stub_app, recorded, stub_principal) = target_stub(
        "stub-switches",
        "/devices",
        &[real_lamp],
        vec![switch(), availability()],
        vec![switch()],
        true,
    )
    .expect("stub builds");

    let app = common::helpers_app(HelpersConfig::new("/helpers").with_proxy(
        ProxyConfig::new(proxy_lamp, real_lamp, ["switch@1"]).with_name("Desk Lamp"),
    ))
    .expect("helpers adapter builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Target emits switch@1 -> proxy mirrors it with causal link.
    let fact_id = harness
        .emit_as(&stub_principal, real_lamp, switch(), json!({ "on": true }))
        .expect("target fact emits");

    let mirrored = common::expect_event_where(&harness, proxy_lamp, switch(), |p| {
        p["on"] == json!(true)
    })
    .await;
    assert_eq!(
        mirrored.causality.caused_by,
        Some(fact_id),
        "mirrored Fact must be causally chained from target Fact"
    );

    // Non-root user Alice has permission on BOTH proxy and real target.
    let alice = PrincipalId::new("/users/alice").expect("valid principal");
    harness
        .register_principal(alice.as_str(), PrincipalKind::Human, SubscriberClass::Standard)
        .expect("register alice");
    grant_principal(&harness, &alice, BusAction::Request, proxy_lamp, switch(), true);
    grant_principal(
        &harness,
        &alice,
        BusAction::Request,
        proxy_lamp,
        switch_toggle_request(),
        true,
    );
    grant_principal(&harness, &alice, BusAction::Request, real_lamp, switch(), true);
    grant_principal(&harness, &alice, BusAction::Receive, real_lamp, switch(), false);
    grant_principal(&harness, &alice, BusAction::Receive, proxy_lamp, switch(), false);
    grant_principal(
        &harness,
        &alice,
        BusAction::Receive,
        proxy_lamp,
        switch_toggle_request(),
        false,
    );
    grant_principal(
        &harness,
        &alice,
        BusAction::Receive,
        proxy_lamp,
        wrath_adapter_sdk::schemas::adapter_error(),
        false,
    );

    // Alice sends switch.toggle.request@1 to proxy -> flips true to false on real_lamp AS Alice!
    let reply = harness
        .request_as(&alice, proxy_lamp, switch_toggle_request(), json!({}), 3000)
        .await
        .expect("toggle request succeeds");
    assert!(
        matches!(reply.kind, EventKind::Response { .. }),
        "expected Response, got {reply:?}"
    );
    assert_eq!(reply.payload["on"], json!(false), "{reply:?}");

    let reqs = recorded.try_iter().collect::<Vec<_>>();
    assert_eq!(reqs.len(), 1, "real_lamp received exactly one command");
    assert_eq!(reqs[0].path, real_lamp);
    assert_eq!(reqs[0].schema, "switch@1");
    assert_eq!(reqs[0].payload, json!({ "on": false }));
    assert_eq!(
        reqs[0].emitter, alice,
        "forwarded request must preserve non-root caller identity (request_for_caller)"
    );
    assert_eq!(
        reqs[0].trace_id,
        reply.causality.trace_id.to_string(),
        "forwarded request must stay in the caller's causal trace"
    );

    // Non-root user Bob has permission ONLY on proxy, NOT on real_lamp (no permission laundering!).
    let bob = PrincipalId::new("/users/bob").expect("valid principal");
    harness
        .register_principal(bob.as_str(), PrincipalKind::Human, SubscriberClass::Standard)
        .expect("register bob");
    grant_principal(&harness, &bob, BusAction::Request, proxy_lamp, switch(), true);
    grant_principal(&harness, &bob, BusAction::Receive, proxy_lamp, switch(), false);
    grant_principal(
        &harness,
        &bob,
        BusAction::Receive,
        proxy_lamp,
        wrath_adapter_sdk::schemas::adapter_error(),
        false,
    );

    let bob_reply = harness
        .request_as(&bob, proxy_lamp, switch(), json!({ "on": true }), 3000)
        .await
        .expect("bob request completes");
    let refused = matches!(bob_reply.kind, EventKind::Rejection { .. })
        || bob_reply.schema == wrath_adapter_sdk::schemas::adapter_error();
    assert!(
        refused,
        "Bob must not launder permissions through proxy: got {bob_reply:?}"
    );
    assert_eq!(
        recorded.try_iter().count(),
        0,
        "real_lamp must NOT receive any request from Bob"
    );
}

// ---------------------------------------------------------------------------
// 3. Critical stays Critical: lock@1 proxy refuses assistant-taint & never emits optimistic state
// ---------------------------------------------------------------------------

#[tokio::test]
async fn critical_lock_proxy_refuses_assistant_taint_and_never_emits_optimistic_state() {
    let harness = TestHarness::new();
    let real_lock = "/devices/real_lock";
    let proxy_lock = "/helpers/front_door_lock";

    // Stub does NOT echo facts automatically so we can prove ZERO optimistic emits on writes.
    let (stub_app, recorded, stub_principal) = target_stub(
        "stub-locks",
        "/devices",
        &[real_lock],
        vec![lock(), availability()],
        vec![lock()],
        false,
    )
    .expect("stub builds");

    // Mount the lock before helpers (or allow reading new critical) so helpers observes lock facts.
    harness.mount_app(stub_app).await.expect("stub mounts");

    let app = common::helpers_app(
        HelpersConfig::new("/helpers").with_proxy(ProxyConfig::new(proxy_lock, real_lock, ["lock@1"])),
    )
    .expect("helpers builds");
    harness
        .bus()
        .grants()
        .allow_reading_new_critical(wrath_core::Adapter::manifest(&*app).principal.clone());
    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");

    // Verify lock@1 schema registered as SafetyClass::Critical.
    let lock_desc = harness
        .bus()
        .schemas()
        .get(&lock())
        .expect("lock@1 registered");
    assert_eq!(
        lock_desc.safety,
        SafetyClass::Critical,
        "lock@1 must remain SafetyClass::Critical"
    );

    // Register an assistant principal with CriticalRule::Never (standard assistant policy) and
    // explicit grants trying to reach proxy_lock and real_lock.
    let assistant = PrincipalId::new("/agents/assistant").expect("valid principal");
    harness
        .register_principal(
            assistant.as_str(),
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .expect("register assistant");
    harness
        .bus()
        .grants()
        .set_critical_rule(assistant.clone(), CriticalRule::Never);
    grant_principal(&harness, &assistant, BusAction::Request, proxy_lock, lock(), true);
    grant_principal(&harness, &assistant, BusAction::Request, real_lock, lock(), true);

    let assistant_reply = harness
        .request_as(&assistant, proxy_lock, lock(), json!({ "locked": false }), 3000)
        .await
        .expect("assistant request returns rejection");
    assert!(
        matches!(
            assistant_reply.kind,
            EventKind::Rejection {
                reason: RejectionReason::Denied { .. },
                ..
            }
        ),
        "assistant must be denied on Critical proxied lock: got {assistant_reply:?}"
    );
    assert!(
        recorded.try_iter().next().is_none(),
        "real_lock must never receive an assistant unlock request"
    );

    // Also test a human caller carrying assistant-tainted provenance (llm_derived && tainted_by_external).
    let tainted_user = PrincipalId::new("/users/tainted_caller").expect("valid principal");
    harness
        .register_principal(
            tainted_user.as_str(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("register tainted_user");
    harness
        .bus()
        .grants()
        .set_critical_rule(tainted_user.clone(), CriticalRule::Owner);
    // Pin grants to the exact mounted ThingIds so newly-mounted Ask doesn't mask taint refusal.
    let proxy_tid = harness
        .bus()
        .paths()
        .resolve(&Path::new(proxy_lock).unwrap())
        .expect("proxy mounted");
    let real_tid = harness
        .bus()
        .paths()
        .resolve(&Path::new(real_lock).unwrap())
        .expect("real lock mounted");
    for tid in [proxy_tid, real_tid] {
        harness
            .grant(
                Grant::new(
                    tainted_user.clone(),
                    BusAction::Request,
                    GrantTarget::Thing(tid),
                    SchemaPattern::Exact(lock()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                )
                .with_constraints(GrantConstraints {
                    deny_tainted_llm: true,
                    ..Default::default()
                }),
            )
            .expect("grant pinned");
    }

    let mut tainted_event = Event::request(
        proxy_tid,
        Path::new(proxy_lock).unwrap(),
        lock(),
        json!({ "locked": false }),
        3000,
        tainted_user.clone(),
        Origin::Human,
    );
    tainted_event.inherit_taint(&Provenance {
        origin: Origin::Human,
        llm_derived: true,
        tainted_by_external: true,
    });
    let tainted_reply = harness
        .bus()
        .request(tainted_event)
        .await
        .expect("tainted request returns rejection");
    assert!(
        matches!(
            tainted_reply.kind,
            EventKind::Rejection {
                reason: RejectionReason::Denied { .. },
                ..
            }
        ),
        "assistant-tainted request must be refused on Critical proxied lock: got {tainted_reply:?}"
    );
    assert!(
        recorded.try_iter().next().is_none(),
        "real_lock must never receive an assistant-tainted unlock request"
    );

    // Authorized owner unlocks via proxy: forwards to real_lock, NEVER emits optimistic state
    // until real_lock itself emits a Fact!
    let owner = PrincipalId::new("/users/owner").expect("valid principal");
    harness
        .register_principal(owner.as_str(), PrincipalKind::Human, SubscriberClass::Standard)
        .expect("register owner");
    harness
        .bus()
        .grants()
        .set_critical_rule(owner.clone(), CriticalRule::Owner);
    for tid in [proxy_tid, real_tid] {
        harness
            .grant(Grant::new(
                owner.clone(),
                BusAction::Request,
                GrantTarget::Thing(tid),
                SchemaPattern::Exact(lock()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("owner request grant");
        harness
            .grant(Grant::new(
                owner.clone(),
                BusAction::Receive,
                GrantTarget::Thing(tid),
                SchemaPattern::Exact(lock()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("owner receive grant");
    }

    let owner_reply = harness
        .request_as(&owner, proxy_lock, lock(), json!({ "locked": false }), 3000)
        .await
        .expect("owner request succeeds");
    assert!(
        matches!(owner_reply.kind, EventKind::Response { .. }),
        "expected owner Response, got {owner_reply:?}"
    );
    assert_eq!(recorded.try_recv().unwrap().emitter, owner);
    assert!(recorded.try_iter().next().is_none());

    // No optimistic Fact emitted by proxy before real_lock emits its own Fact!
    common::assert_no_fact(&harness, proxy_lock, lock(), QUIET).await;

    // Now real_lock reports its actual state -> proxy mirrors it.
    harness
        .emit_as(&stub_principal, real_lock, lock(), json!({ "locked": false }))
        .expect("real lock emits");
    let lock_fact = common::expect_fact_where(&harness, proxy_lock, lock(), |p| {
        p["locked"] == json!(false)
    })
    .await;
    assert_eq!(lock_fact["locked"], json!(false));
}

// ---------------------------------------------------------------------------
// 4. Linear calibration & Invert transforms
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sensor_proxy_applies_linear_calibration_and_invert_transforms() {
    let harness = TestHarness::new();
    let raw_temp = "/sensors/living_temp";
    let cal_temp = "/helpers/living_temp_cal";
    let raw_contact = "/sensors/front_door_nc";
    let inv_contact = "/helpers/front_door";

    let (stub_app, _recorded, stub_principal) = target_stub(
        "stub-sensors",
        "/sensors",
        &[raw_temp, raw_contact],
        vec![temperature(), contact(), availability()],
        vec![],
        false,
    )
    .expect("stub builds");

    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_proxy(
                ProxyConfig::new(cal_temp, raw_temp, ["temperature@1"]).with_transform(
                    ProxyTransform::Linear {
                        scale: 1.0,
                        offset: -0.5,
                    },
                ),
            )
            .with_proxy(
                ProxyConfig::new(inv_contact, raw_contact, ["contact@1"])
                    .with_transform(ProxyTransform::Invert),
            ),
    )
    .expect("helpers builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Linear calibration: 22.5 * 1.0 - 0.5 = 22.0.
    let temp_id = harness
        .emit_as(
            &stub_principal,
            raw_temp,
            temperature(),
            json!({ "celsius": 22.5 }),
        )
        .expect("temp emits");
    let cal_event = common::expect_event_where(&harness, cal_temp, temperature(), |p| {
        p["celsius"]
            .as_f64()
            .is_some_and(|v| (v - 22.0).abs() < 1e-9)
    })
    .await;
    assert_eq!(cal_event.causality.caused_by, Some(temp_id));

    // Invert normally-closed contact sensor: open: true -> open: false (and contact: false -> true).
    let contact_id = harness
        .emit_as(
            &stub_principal,
            raw_contact,
            contact(),
            json!({ "open": true, "contact": false }),
        )
        .expect("contact emits");
    let inv_event = common::expect_event_where(&harness, inv_contact, contact(), |p| {
        p["open"] == json!(false) && p["contact"] == json!(true)
    })
    .await;
    assert_eq!(inv_event.causality.caused_by, Some(contact_id));
}

// ---------------------------------------------------------------------------
// 5. Failover: primary stale -> fallback reading -> primary returns up -> switches back
// ---------------------------------------------------------------------------

#[tokio::test]
async fn failover_switches_to_fallback_on_stale_and_recovers_on_up() {
    let harness = TestHarness::new();
    let primary = "/sensors/temp_primary";
    let backup = "/sensors/temp_backup";
    let proxy_temp = "/helpers/room_temp";

    let (stub_app, _recorded, stub_principal) = target_stub(
        "stub-temp-pair",
        "/sensors",
        &[primary, backup],
        vec![temperature(), availability()],
        vec![],
        false,
    )
    .expect("stub builds");

    let app = common::helpers_app(HelpersConfig::new("/helpers").with_proxy(
        ProxyConfig::new(proxy_temp, primary, ["temperature@1"]).with_fallback(backup),
    ))
    .expect("helpers builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Both report initial readings; primary is active so proxy mirrors primary (22.0).
    harness
        .emit_as(
            &stub_principal,
            primary,
            temperature(),
            json!({ "celsius": 22.0 }),
        )
        .expect("primary temp emits");
    common::expect_fact_where(&harness, proxy_temp, temperature(), |p| {
        p["celsius"].as_f64().is_some_and(|v| (v - 22.0).abs() < 1e-9)
    })
    .await;

    harness
        .emit_as(
            &stub_principal,
            backup,
            temperature(),
            json!({ "celsius": 19.5 }),
        )
        .expect("backup temp emits");
    // Backup is inactive, so proxy must NOT switch to 19.5 yet.
    common::assert_no_fact(&harness, proxy_temp, temperature(), QUIET).await;

    // Primary goes stale -> proxy seamlessly emits backup's latest reading (19.5)!
    let stale_id = harness
        .emit_as(
            &stub_principal,
            primary,
            availability(),
            json!({ "status": "stale" }),
        )
        .expect("primary stale emits");
    let failover_ev = common::expect_event_where(&harness, proxy_temp, temperature(), |p| {
        p["celsius"].as_f64().is_some_and(|v| (v - 19.5).abs() < 1e-9)
    })
    .await;
    assert_eq!(failover_ev.causality.caused_by, Some(stale_id));

    // Backup updates to 19.8 while active -> proxy emits 19.8.
    harness
        .emit_as(
            &stub_principal,
            backup,
            temperature(),
            json!({ "celsius": 19.8 }),
        )
        .expect("backup update emits");
    common::expect_fact_where(&harness, proxy_temp, temperature(), |p| {
        p["celsius"].as_f64().is_some_and(|v| (v - 19.8).abs() < 1e-9)
    })
    .await;

    // Primary returns up -> proxy automatically switches back to primary's 22.0!
    let up_id = harness
        .emit_as(
            &stub_principal,
            primary,
            availability(),
            json!({ "status": "up" }),
        )
        .expect("primary up emits");
    let recovered = common::expect_event_where(&harness, proxy_temp, temperature(), |p| {
        p["celsius"].as_f64().is_some_and(|v| (v - 22.0).abs() < 1e-9)
    })
    .await;
    assert_eq!(recovered.causality.caused_by, Some(up_id));

    // Both primary and backup go down -> proxy emits availability@1 down/stale.
    harness
        .emit_as(
            &stub_principal,
            primary,
            availability(),
            json!({ "status": "down" }),
        )
        .expect("primary down emits");
    harness
        .emit_as(
            &stub_principal,
            backup,
            availability(),
            json!({ "status": "down" }),
        )
        .expect("backup down emits");
    let avail = common::expect_fact_where(&harness, proxy_temp, availability(), |p| {
        matches!(p["status"].as_str(), Some("down" | "stale"))
    })
    .await;
    assert_eq!(avail["status"], json!("down"));
}

// ---------------------------------------------------------------------------
// 6. Cycle rejection (startup + live repoint) & live repointing
// ---------------------------------------------------------------------------

#[test]
fn startup_rejects_proxy_cycles() {
    // Self-cycle A -> A
    let self_cycle = HelpersConfig::new("/helpers").with_proxy(ProxyConfig::new(
        "/helpers/a",
        "/helpers/a",
        ["switch@1"],
    ));
    assert!(matches!(
        self_cycle.validate().unwrap_err(),
        HelpersError::GroupCycle(_)
    ));

    // Two-proxy cycle A -> B -> A
    let two_cycle = HelpersConfig::new("/helpers")
        .with_proxy(ProxyConfig::new("/helpers/a", "/helpers/b", ["switch@1"]))
        .with_proxy(ProxyConfig::new("/helpers/b", "/helpers/a", ["switch@1"]));
    assert!(matches!(
        two_cycle.validate().unwrap_err(),
        HelpersError::GroupCycle(_)
    ));

    // Proxy -> Group -> Proxy cycle
    let group_proxy_cycle = HelpersConfig::new("/helpers")
        .with_proxy(ProxyConfig::new("/helpers/p", "/helpers/g", ["switch@1"]))
        .with_group(GroupConfig::new(
            "/helpers/g",
            "Group",
            GroupKind::Switch,
            vec![GroupMember::switch("/helpers/p")],
        ));
    assert!(matches!(
        group_proxy_cycle.validate().unwrap_err(),
        HelpersError::GroupCycle(_)
    ));

    // Fallback cycle: A (fallback B) and B -> A
    let fallback_cycle = HelpersConfig::new("/helpers")
        .with_proxy(
            ProxyConfig::new("/helpers/a", "/devices/real", ["switch@1"])
                .with_fallback("/helpers/b"),
        )
        .with_proxy(ProxyConfig::new("/helpers/b", "/helpers/a", ["switch@1"]));
    assert!(matches!(
        fallback_cycle.validate().unwrap_err(),
        HelpersError::GroupCycle(_)
    ));
}

#[tokio::test]
async fn live_repoint_swaps_target_and_refuses_cycles() {
    let harness = TestHarness::new();
    let lamp_a = "/devices/lamp_a";
    let lamp_b = "/devices/lamp_b";
    let proxy_a = "/helpers/proxy_a";
    let proxy_b = "/helpers/proxy_b";

    let (stub_app, recorded, stub_principal) = target_stub(
        "stub-repoint",
        "/devices",
        &[lamp_a, lamp_b],
        vec![switch(), availability()],
        vec![switch()],
        true,
    )
    .expect("stub builds");

    // Acyclic chain at startup: proxy_a -> proxy_b -> lamp_a.
    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_proxy(ProxyConfig::new(proxy_a, proxy_b, ["switch@1"]))
            .with_proxy(ProxyConfig::new(proxy_b, lamp_a, ["switch@1"])),
    )
    .expect("helpers builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Attempting to repoint proxy_b -> proxy_a creates cycle proxy_a -> proxy_b -> proxy_a: REFUSED!
    let cycle_reply = harness
        .request(
            proxy_b,
            helper_proxy_repoint(),
            json!({ "target": proxy_a }),
        )
        .await
        .expect("repoint returns error response");
    assert_eq!(
        cycle_reply.schema,
        wrath_adapter_sdk::schemas::adapter_error(),
        "cyclic repoint must return adapter.error@1, got {cycle_reply:?}"
    );
    assert_eq!(cycle_reply.payload["code"], json!("group_cycle"));

    // Repointing proxy_b -> lamp_b is acyclic: ACCEPTED!
    let ok_reply = harness
        .request(
            proxy_b,
            helper_proxy_repoint(),
            json!({ "target": lamp_b }),
        )
        .await
        .expect("repoint succeeds");
    assert!(
        matches!(ok_reply.kind, EventKind::Response { .. }),
        "expected Response, got {ok_reply:?}"
    );
    assert_eq!(ok_reply.payload["ok"], json!(true));
    assert_eq!(ok_reply.payload["target"], json!(lamp_b));

    // Commands to proxy_b now go to lamp_b, and lamp_b's Facts mirror through proxy_b -> proxy_a!
    let cmd_reply = harness
        .request(proxy_b, switch(), json!({ "on": true }))
        .await
        .expect("switch command succeeds");
    assert!(matches!(cmd_reply.kind, EventKind::Response { .. }));

    let reqs = recorded.try_iter().collect::<Vec<_>>();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].path, lamp_b);

    // Both proxy_b and chained proxy_a mirror lamp_b's echoed Fact!
    common::expect_fact_where(&harness, proxy_b, switch(), |p| p["on"] == json!(true)).await;
    common::expect_fact_where(&harness, proxy_a, switch(), |p| p["on"] == json!(true)).await;
    harness.drain_events();

    // Old target lamp_a emitting off is ignored by proxy_b.
    harness
        .emit_as(&stub_principal, lamp_a, switch(), json!({ "on": false }))
        .expect("lamp_a emits");
    common::assert_no_fact(&harness, proxy_b, switch(), QUIET).await;
}

// ---------------------------------------------------------------------------
// 7. Read-only proxy emits Facts and refuses ALL Requests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn read_only_proxy_emits_facts_and_refuses_requests() {
    let harness = TestHarness::new();
    let real_switch = "/devices/ro_switch";
    let ro_proxy = "/helpers/ro_switch_view";

    let (stub_app, recorded, stub_principal) = target_stub(
        "stub-ro",
        "/devices",
        &[real_switch],
        vec![switch(), availability()],
        vec![switch()],
        true,
    )
    .expect("stub builds");

    let app = common::helpers_app(HelpersConfig::new("/helpers").with_proxy(
        ProxyConfig::new(ro_proxy, real_switch, ["switch@1"]).with_read_only(true),
    ))
    .expect("helpers builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Target emits Fact -> read-only proxy mirrors it!
    harness
        .emit_as(&stub_principal, real_switch, switch(), json!({ "on": true }))
        .expect("real switch emits");
    common::expect_fact_where(&harness, ro_proxy, switch(), |p| p["on"] == json!(true)).await;

    // Requests sent to read-only proxy are refused (zero requests accepted).
    for (schema, payload) in [
        (switch(), json!({ "on": false })),
        (switch_toggle_request(), json!({})),
        (helper_proxy_repoint(), json!({ "target": "/devices/other" })),
    ] {
        let reply = harness
            .request(ro_proxy, schema.clone(), payload)
            .await
            .expect("request returns rejection");
        assert!(
            matches!(reply.kind, EventKind::Rejection { .. }),
            "read-only proxy must refuse {schema} requests, got {reply:?}"
        );
    }

    assert!(
        recorded.try_iter().next().is_none(),
        "read-only proxy must never forward any request to its target"
    );

    // Unused import guard for cover() check: verify cover@1 registers as Critical too.
    let cover_cfg = ProxyConfig::new("/helpers/garage_proxy", "/devices/garage", ["cover@1"])
        .parse()
        .expect("cover proxy parses");
    assert_eq!(cover_cfg.traits[0].schema, cover());
    assert_eq!(
        cover_cfg.traits[0].schema_descriptor().safety,
        SafetyClass::Critical
    );
}

// ---------------------------------------------------------------------------
// 8. Command failover & inverted switch proxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn switch_proxy_fails_over_commands_to_fallback_and_recovers() {
    let harness = TestHarness::new();
    let primary = "/devices/relay_primary";
    let backup = "/devices/relay_backup";
    let proxy_sw = "/helpers/critical_pump";

    let (stub_app, recorded, stub_principal) = target_stub(
        "stub-failover-sw",
        "/devices",
        &[primary, backup],
        vec![switch(), availability()],
        vec![switch()],
        true,
    )
    .expect("stub builds");

    let app = common::helpers_app(HelpersConfig::new("/helpers").with_proxy(
        ProxyConfig::new(proxy_sw, primary, ["switch@1"]).with_fallback(backup),
    ))
    .expect("helpers builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Primary offline -> command routes to backup.
    harness
        .emit_as(
            &stub_principal,
            primary,
            availability(),
            json!({ "status": "offline" }),
        )
        .expect("primary offline");
    common::expect_fact_where(&harness, proxy_sw, availability(), |p| {
        p["status"] == json!("up")
    })
    .await;

    let r1 = harness
        .request(proxy_sw, switch(), json!({ "on": true }))
        .await
        .expect("failover command succeeds");
    assert!(matches!(r1.kind, EventKind::Response { .. }));
    assert_eq!(recorded.try_recv().unwrap().path, backup);

    // Primary online -> command routes back to primary.
    harness
        .emit_as(
            &stub_principal,
            primary,
            availability(),
            json!({ "status": "online" }),
        )
        .expect("primary online");
    // Give the observer a moment to process primary availability Fact by sending a primary fact.
    harness
        .emit_as(&stub_principal, primary, switch(), json!({ "on": false }))
        .expect("primary switch fact");
    common::expect_fact_where(&harness, proxy_sw, switch(), |p| p["on"] == json!(false)).await;

    let r2 = harness
        .request(proxy_sw, switch(), json!({ "on": true }))
        .await
        .expect("recovered command succeeds");
    assert!(matches!(r2.kind, EventKind::Response { .. }));
    assert_eq!(recorded.try_recv().unwrap().path, primary);
}

#[tokio::test]
async fn inverted_switch_proxy_flips_both_facts_and_requests() {
    let harness = TestHarness::new();
    let real_sw = "/devices/nc_relay";
    let inv_sw = "/helpers/inv_relay";

    let (stub_app, recorded, stub_principal) = target_stub(
        "stub-inv-sw",
        "/devices",
        &[real_sw],
        vec![switch(), availability()],
        vec![switch()],
        true,
    )
    .expect("stub builds");

    let app = common::helpers_app(HelpersConfig::new("/helpers").with_proxy(
        ProxyConfig::new(inv_sw, real_sw, ["switch@1"]).with_transform(ProxyTransform::Invert),
    ))
    .expect("helpers builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Target emits on: true -> proxy mirrors on: false.
    harness
        .emit_as(&stub_principal, real_sw, switch(), json!({ "on": true }))
        .expect("real emits true");
    common::expect_fact_where(&harness, inv_sw, switch(), |p| p["on"] == json!(false)).await;

    // Request on: true on proxy -> forwards on: false to target -> target echoes false -> proxy mirrors true!
    let reply = harness
        .request(inv_sw, switch(), json!({ "on": true }))
        .await
        .expect("inverted request succeeds");
    assert!(matches!(reply.kind, EventKind::Response { .. }));
    assert_eq!(reply.payload["on"], json!(true));
    assert_eq!(recorded.try_recv().unwrap().payload, json!({ "on": false }));
    common::expect_fact_where(&harness, inv_sw, switch(), |p| p["on"] == json!(true)).await;
}

// ---------------------------------------------------------------------------
// 9. Live repoint authorization: owner-only, non-LLM, protects Critical & prevents read laundering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn repoint_requires_clean_owner_and_refuses_non_owner_family_and_assistant() {
    let harness = TestHarness::new();
    let sw_a = "/devices/sw/a";
    let sw_b = "/devices/sw/b";
    let lock_a = "/devices/lock/a";
    let lock_b = "/devices/lock/b";
    let proxy_sw = "/helpers/living_sw";
    let proxy_lock = "/helpers/front_lock";

    let (sw_stub, _sw_recorded, sw_principal) = target_stub(
        "stub-auth-sw",
        "/devices/sw",
        &[sw_a, sw_b],
        vec![switch(), availability()],
        vec![switch()],
        true,
    )
    .expect("sw stub builds");
    let (lock_stub, lock_recorded, _lock_principal) = target_stub(
        "stub-auth-lock",
        "/devices/lock",
        &[lock_a, lock_b],
        vec![lock(), availability()],
        vec![lock()],
        false,
    )
    .expect("lock stub builds");

    harness.mount_app(sw_stub).await.expect("sw stub mounts");
    harness.mount_app(lock_stub).await.expect("lock stub mounts");

    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_proxy(ProxyConfig::new(proxy_sw, sw_a, ["switch@1"]))
            .with_proxy(ProxyConfig::new(proxy_lock, lock_a, ["lock@1"])),
    )
    .expect("helpers builds");
    harness
        .bus()
        .grants()
        .allow_reading_new_critical(wrath_core::Adapter::manifest(&*app).principal.clone());
    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");

    let grant_repoint_access = |who: &PrincipalId| {
        for target in [proxy_sw, proxy_lock] {
            grant_principal(
                &harness,
                who,
                BusAction::Request,
                target,
                helper_proxy_repoint(),
                false,
            );
            grant_principal(
                &harness,
                who,
                BusAction::Receive,
                target,
                helper_proxy_repoint(),
                false,
            );
            grant_principal(
                &harness,
                who,
                BusAction::Receive,
                target,
                wrath_adapter_sdk::schemas::adapter_error(),
                false,
            );
        }
    };

    // 1. Family member (CriticalRule::AskFirst) must NOT repoint standard or Critical proxies.
    let family = PrincipalId::new("/users/family_member").expect("valid principal");
    harness
        .register_principal(family.as_str(), PrincipalKind::Human, SubscriberClass::Standard)
        .expect("register family");
    harness
        .bus()
        .grants()
        .set_critical_rule(family.clone(), CriticalRule::AskFirst);
    grant_repoint_access(&family);
    grant_principal(&harness, &family, BusAction::Receive, proxy_sw, switch(), false);

    for (proxy, new_target) in [(proxy_sw, sw_b), (proxy_lock, lock_b)] {
        let payload = json!({ "target": new_target });
        let reply = if proxy == proxy_lock {
            // Even approving the request cannot give the member owner authority.
            harness.assert_ask_required(&family, proxy, helper_proxy_repoint(), payload)
                .await.approve().await.unwrap()
        } else {
            harness.request_as(&family, proxy, helper_proxy_repoint(), payload, 3000)
                .await.expect("family repoint returns error")
        };
        assert_eq!(
            reply.schema,
            wrath_adapter_sdk::schemas::adapter_error(),
            "family repoint on {proxy} must return adapter.error@1, got {reply:?}"
        );
        assert_eq!(reply.payload["code"], json!("denied"));
    }

    // Verify no confused-deputy read laundering: sw_b facts are NOT mirrored to proxy_sw.
    harness
        .emit_as(&sw_principal, sw_b, switch(), json!({ "on": true }))
        .expect("sw_b emits");
    common::assert_no_fact(&harness, proxy_sw, switch(), QUIET).await;

    // 2. Unprivileged non-owner human (no CriticalRule) is also denied.
    let guest = PrincipalId::new("/users/guest").expect("valid principal");
    harness
        .register_principal(guest.as_str(), PrincipalKind::Human, SubscriberClass::Standard)
        .expect("register guest");
    grant_repoint_access(&guest);

    let guest_reply = harness
        .request_as(
            &guest,
            proxy_sw,
            helper_proxy_repoint(),
            json!({ "target": sw_b }),
            3000,
        )
        .await
        .expect("guest repoint returns error");
    assert_eq!(
        guest_reply.schema,
        wrath_adapter_sdk::schemas::adapter_error(),
        "guest repoint must return adapter.error@1, got {guest_reply:?}"
    );
    assert_eq!(guest_reply.payload["code"], json!("denied"));

    // 3. LlmAgent principal is denied even if misconfigured with CriticalRule::Owner.
    let assistant = PrincipalId::new("/agents/repoint_bot").expect("valid principal");
    harness
        .register_principal(assistant.as_str(), PrincipalKind::LlmAgent, SubscriberClass::Agent)
        .expect("register assistant");
    harness
        .bus()
        .grants()
        .set_critical_rule(assistant.clone(), CriticalRule::Owner);
    grant_repoint_access(&assistant);

    let assistant_reply = harness
        .request_as(
            &assistant,
            proxy_sw,
            helper_proxy_repoint(),
            json!({ "target": sw_b }),
            3000,
        )
        .await
        .expect("assistant repoint returns error");
    assert_eq!(
        assistant_reply.schema,
        wrath_adapter_sdk::schemas::adapter_error(),
        "assistant repoint must return adapter.error@1, got {assistant_reply:?}"
    );
    assert_eq!(assistant_reply.payload["code"], json!("denied"));

    // 4. Owner carrying llm_derived (clean or tainted LLM chain) is denied on Critical lock proxy.
    let owner = PrincipalId::new("/users/house_owner").expect("valid principal");
    harness
        .register_principal(owner.as_str(), PrincipalKind::Human, SubscriberClass::Standard)
        .expect("register owner");
    harness
        .bus()
        .grants()
        .set_critical_rule(owner.clone(), CriticalRule::Owner);
    grant_repoint_access(&owner);

    let proxy_lock_tid = harness
        .bus()
        .paths()
        .resolve(&Path::new(proxy_lock).unwrap())
        .expect("proxy_lock mounted");
    let lock_b_tid = harness
        .bus()
        .paths()
        .resolve(&Path::new(lock_b).unwrap())
        .expect("lock_b mounted");

    for tainted_by_external in [false, true] {
        let mut llm_event = Event::request(
            proxy_lock_tid,
            Path::new(proxy_lock).unwrap(),
            helper_proxy_repoint(),
            json!({ "target": lock_b }),
            3000,
            owner.clone(),
            Origin::Human,
        );
        llm_event.inherit_taint(&Provenance {
            origin: Origin::Human,
            llm_derived: true,
            tainted_by_external,
        });
        let reply = harness
            .bus()
            .request(llm_event)
            .await
            .expect("llm-derived repoint returns error");
        assert!(matches!(reply.kind, EventKind::Rejection {
            reason: RejectionReason::Denied { .. }, ..
        }), "llm_derived repoint must be denied before delivery, got {reply:?}");
        assert_eq!(harness.bus().pending_ask_count(), 0);
    }

    // 5. Clean owner succeeds on both standard and Critical lock proxies.
    let ok_sw = harness
        .request_as(
            &owner,
            proxy_sw,
            helper_proxy_repoint(),
            json!({ "target": sw_b }),
            3000,
        )
        .await
        .expect("clean owner repoints switch proxy");
    assert!(matches!(ok_sw.kind, EventKind::Response { .. }));
    assert_eq!(ok_sw.payload["ok"], json!(true));
    assert_eq!(ok_sw.payload["target"], json!(sw_b));

    let ok_lock = harness
        .request_as(
            &owner,
            proxy_lock,
            helper_proxy_repoint(),
            json!({ "target": lock_b }),
            3000,
        )
        .await
        .expect("clean owner repoints lock proxy");
    assert!(matches!(ok_lock.kind, EventKind::Response { .. }));
    assert_eq!(ok_lock.payload["ok"], json!(true));
    assert_eq!(ok_lock.payload["target"], json!(lock_b));

    // Subsequent owner lock command routes to lock_b (proving repoint took effect only for owner).
    for tid in [proxy_lock_tid, lock_b_tid] {
        harness
            .grant(Grant::new(
                owner.clone(),
                BusAction::Request,
                GrantTarget::Thing(tid),
                SchemaPattern::Exact(lock()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("owner lock request grant");
        harness
            .grant(Grant::new(
                owner.clone(),
                BusAction::Receive,
                GrantTarget::Thing(tid),
                SchemaPattern::Exact(lock()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("owner lock receive grant");
    }
    let lock_cmd = harness
        .request_as(&owner, proxy_lock, lock(), json!({ "locked": true }), 3000)
        .await
        .expect("owner lock command succeeds");
    assert!(matches!(lock_cmd.kind, EventKind::Response { .. }));
    let reqs = lock_recorded.try_iter().collect::<Vec<_>>();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].path, lock_b);
}

// ---------------------------------------------------------------------------
// 10. Live repoint away from a down target recovers availability@1 to "up"
// ---------------------------------------------------------------------------

#[tokio::test]
async fn live_repoint_away_from_down_target_recovers_availability() {
    let harness = TestHarness::new();
    let down_a = "/devices/down_a";
    let healthy_b = "/devices/healthy_b";
    let fb_primary = "/devices/fb_primary";
    let fb_backup = "/devices/fb_backup";
    let healthy_c = "/devices/healthy_c";
    let proxy_single = "/helpers/single_avail";
    let proxy_pair = "/helpers/pair_avail";

    let (stub_app, _recorded, stub_principal) = target_stub(
        "stub-repoint-avail",
        "/devices",
        &[down_a, healthy_b, fb_primary, fb_backup, healthy_c],
        vec![switch(), availability()],
        vec![switch()],
        true,
    )
    .expect("stub builds");

    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_proxy(ProxyConfig::new(proxy_single, down_a, ["switch@1"]))
            .with_proxy(
                ProxyConfig::new(proxy_pair, fb_primary, ["switch@1"]).with_fallback(fb_backup),
            ),
    )
    .expect("helpers builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Case 1: Single-target proxy (fallback: None) goes down, then repoints to a target that
    // never emits availability@1 -> proxy immediately recovers availability@1 to "up".
    harness
        .emit_as(
            &stub_principal,
            down_a,
            availability(),
            json!({ "status": "down" }),
        )
        .expect("down_a down");
    common::expect_fact_where(&harness, proxy_single, availability(), |p| {
        p["status"] == json!("down")
    })
    .await;
    harness.drain_events();

    let single_repoint = harness
        .request(
            proxy_single,
            helper_proxy_repoint(),
            json!({ "target": healthy_b }),
        )
        .await
        .expect("single repoint succeeds");
    assert_eq!(single_repoint.payload["ok"], json!(true));

    let single_avail = common::expect_fact_where(&harness, proxy_single, availability(), |p| {
        p["status"] == json!("up")
    })
    .await;
    assert_eq!(single_avail["status"], json!("up"));

    // healthy_b facts mirror cleanly without ever emitting availability@1.
    harness
        .emit_as(&stub_principal, healthy_b, switch(), json!({ "on": true }))
        .expect("healthy_b emits");
    common::expect_fact_where(&harness, proxy_single, switch(), |p| {
        p["on"] == json!(true)
    })
    .await;

    // Case 2: Fallback proxy where both primary and backup are down, then repointed to healthy_c
    // (which never emits availability@1) -> proxy immediately recovers availability@1 to "up".
    harness
        .emit_as(
            &stub_principal,
            fb_primary,
            availability(),
            json!({ "status": "down" }),
        )
        .expect("fb_primary down");
    harness
        .emit_as(
            &stub_principal,
            fb_backup,
            availability(),
            json!({ "status": "down" }),
        )
        .expect("fb_backup down");
    common::expect_fact_where(&harness, proxy_pair, availability(), |p| {
        p["status"] == json!("down")
    })
    .await;
    harness.drain_events();

    let pair_repoint = harness
        .request(
            proxy_pair,
            helper_proxy_repoint(),
            json!({ "target": healthy_c }),
        )
        .await
        .expect("pair repoint succeeds");
    assert_eq!(pair_repoint.payload["ok"], json!(true));

    let pair_avail = common::expect_fact_where(&harness, proxy_pair, availability(), |p| {
        p["status"] == json!("up")
    })
    .await;
    assert_eq!(pair_avail["status"], json!("up"));
}

// ---------------------------------------------------------------------------
// 11. Concurrent repoints serialize graph, state, and observer generation atomically
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_repoints_keep_graph_and_state_synchronized() {
    let harness = TestHarness::new();
    let lamp_a = "/devices/conc_a";
    let lamp_b = "/devices/conc_b";
    let lamp_c = "/devices/conc_c";
    let proxy_a = "/helpers/conc_proxy_a";
    let proxy_b = "/helpers/conc_proxy_b";

    let (stub_app, _recorded, stub_principal) = target_stub(
        "stub-conc",
        "/devices",
        &[lamp_a, lamp_b, lamp_c],
        vec![switch(), availability()],
        vec![switch()],
        true,
    )
    .expect("stub builds");

    let app = common::helpers_app(
        HelpersConfig::new("/helpers")
            .with_proxy(ProxyConfig::new(proxy_a, lamp_a, ["switch@1"]))
            .with_proxy(ProxyConfig::new(proxy_b, lamp_b, ["switch@1"])),
    )
    .expect("helpers builds");

    common::mount_helpers(&harness, app)
        .await
        .expect("helpers mounts");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // Mutual concurrent cycle race: proxy_a -> proxy_b and proxy_b -> proxy_a at once.
    // Fixed dep_graph -> state lock ordering ensures one commits and the other hits group_cycle.
    let (r_ab, r_ba) = tokio::join!(
        harness.request(
            proxy_a,
            helper_proxy_repoint(),
            json!({ "target": proxy_b }),
        ),
        harness.request(
            proxy_b,
            helper_proxy_repoint(),
            json!({ "target": proxy_a }),
        ),
    );
    let r_ab = r_ab.expect("r_ab completes");
    let r_ba = r_ba.expect("r_ba completes");
    let ab_ok = r_ab.payload.get("ok") == Some(&json!(true));
    let ba_ok = r_ba.payload.get("ok") == Some(&json!(true));
    assert!(
        ab_ok ^ ba_ok,
        "exactly one side of a mutual concurrent repoint must succeed: ab={r_ab:?}, ba={r_ba:?}"
    );
    let rejected = if ab_ok { &r_ba } else { &r_ab };
    assert_eq!(rejected.schema, wrath_adapter_sdk::schemas::adapter_error());
    assert_eq!(rejected.payload["code"], json!("group_cycle"));

    // Concurrent repoints on the same proxy must both finish cleanly with subscriptions matching
    // whichever target committed last, without breaking future cycle checks.
    let target_proxy = if ab_ok { proxy_b } else { proxy_a };
    let upstream_proxy = if ab_ok { proxy_a } else { proxy_b };
    let (r1, r2) = tokio::join!(
        harness.request(
            target_proxy,
            helper_proxy_repoint(),
            json!({ "target": lamp_b }),
        ),
        harness.request(
            target_proxy,
            helper_proxy_repoint(),
            json!({ "target": lamp_c }),
        ),
    );
    assert_eq!(r1.expect("r1").payload["ok"], json!(true));
    assert_eq!(r2.expect("r2").payload["ok"], json!(true));

    // Cycle check against upstream_proxy must still see the intact graph.
    let still_cyclic = harness
        .request(
            target_proxy,
            helper_proxy_repoint(),
            json!({ "target": upstream_proxy }),
        )
        .await
        .expect("cycle check completes");
    assert_eq!(
        still_cyclic.schema,
        wrath_adapter_sdk::schemas::adapter_error()
    );
    assert_eq!(still_cyclic.payload["code"], json!("group_cycle"));

    // Final repoint to lamp_c immediately observes lamp_c facts (proving generation tracking stayed
    // synchronized with the observer supervisor).
    let final_repoint = harness
        .request(
            target_proxy,
            helper_proxy_repoint(),
            json!({ "target": lamp_c }),
        )
        .await
        .expect("final repoint succeeds");
    assert_eq!(final_repoint.payload["ok"], json!(true));
    harness
        .emit_as(&stub_principal, lamp_c, switch(), json!({ "on": true }))
        .expect("lamp_c emits");
    common::expect_fact_where(&harness, target_proxy, switch(), |p| {
        p["on"] == json!(true)
    })
    .await;
}