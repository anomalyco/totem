//! **M6.** A forwarded `Fact` that has to be re-emitted through the Hub adapter — because the
//! authoritative local Thing is owned by the Hub federation adapter, not by the peer — used to be
//! authorised by a hand-rolled scan of the peer's grants ("is there an `Allow` and no `Deny`").
//! That scan silently dropped the peer's own `max_hops` and `deny_tainted_llm` constraints and
//! never enforced a single rate-limit bucket.
//!
//! These tests drive `BusEndpoint::emit_forwarded_fact` on that exact path and prove the peer's
//! **full** `GrantCheck` is now evaluated by `wrath-core`, constraints and rate limits included.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::{oneshot, watch};
use wrath_adapter_federation::{BusEndpoint, FederationHubAdapter};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, BusId, Causality, CoreError, Event,
    EventBus, Grant, GrantConstraints, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, Provenance, RateLimit, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor, ThingId,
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

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

const THING_PATH: &str = "/edge/garage/sensor-1";

struct ContextCapturer {
    manifest: AdapterManifest,
    tx: tokio::sync::Mutex<Option<oneshot::Sender<AdapterContext>>>,
}

#[async_trait]
impl Adapter for ContextCapturer {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        if let Some(tx) = self.tx.lock().await.take() {
            let _ = tx.send(ctx);
        }
        let _ = shutdown.changed().await;
        Ok(())
    }
}

/// The peer's `Emit` grant, carrying every constraint the old hand-rolled check ignored.
fn constrained_emit_grant(peer: &PrincipalId) -> Grant {
    Grant::new(
        peer.clone(),
        BusAction::Emit,
        GrantTarget::PathGlob(pg("/edge/garage/**")),
        SchemaPattern::Any,
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_constraints(GrantConstraints {
        max_rate: Some(RateLimit {
            max_events: 1,
            window_ms: 60_000,
            cooldown_ms: None,
        }),
        deny_tainted_llm: true,
        max_hops: Some(2),
        expires_at: None,
    })
}

struct Fixture {
    endpoint: BusEndpoint,
    thing: ThingId,
    peer: PrincipalId,
}

async fn fixture() -> Fixture {
    let bus = EventBus::new("hub-peer-constraints");
    let hub_principal = principal("/adapters/federation-hub");
    let peer = principal("/principals/edge-peer");
    let temp = schema("telemetry.temp@1");

    bus.schemas()
        .register(Schema::new(temp.clone(), json!({})).with_retained(true))
        .unwrap();

    // The Hub federation adapter owns the proxy Thing, so the peer's own session can never emit
    // Facts on it and the bridge has to re-emit through `hub_ctx`.
    let thing = bus
        .paths()
        .register_owned(
            p(THING_PATH),
            vec![temp.clone()],
            Vec::new(),
            hub_principal.clone(),
        )
        .unwrap();

    bus.grants()
        .register_principal(peer.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    bus.grants()
        .register_principal(
            hub_principal.clone(),
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        );

    bus.grants().add_grant(constrained_emit_grant(&peer)).unwrap();
    bus.grants()
        .add_grant(Grant::new(
            peer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(pg("/edge/garage/**")),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    for action in [BusAction::Emit, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                hub_principal.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }

    let (tx, rx) = oneshot::channel();
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor
        .start_root_adapter(Arc::new(ContextCapturer {
            manifest: FederationHubAdapter::default_manifest(),
            tx: tokio::sync::Mutex::new(Some(tx)),
        }))
        .unwrap();
    let hub_ctx = rx.await.unwrap();

    let token = bus
        .grants()
        .mint_stream_token(
            &peer,
            GrantTarget::PathGlob(pg("/edge/garage/**")),
            SchemaPattern::Any,
            3_600,
        )
        .unwrap();
    let session = hub_ctx.open_session(&token).unwrap();

    Fixture {
        endpoint: BusEndpoint::from_session(session, token, BusId::new("hub"), Some(hub_ctx)),
        thing,
        peer,
    }
}

fn fact(fx: &Fixture, provenance: Provenance, hop_count: u8) -> Event {
    let mut event = Event::fact(
        fx.thing,
        p(THING_PATH),
        schema("telemetry.temp@1"),
        json!({ "celsius": 21.5 }),
        fx.peer.clone(),
        Origin::Adapter,
    );
    event.inherit_taint(&provenance);
    event.causality = Causality::with_hops(hop_count);
    event
}

#[tokio::test]
async fn a_tainted_llm_fact_from_a_peer_with_deny_tainted_llm_is_refused() {
    let fx = fixture().await;
    let tainted = Provenance {
        origin: Origin::LlmDerived,
        tainted_by_external: true,
        llm_derived: true,
    };
    let err = fx
        .endpoint
        .emit_forwarded_fact(fact(&fx, tainted, 1))
        .expect_err("deny_tainted_llm must survive the hub-proxy re-emit path");
    assert!(
        matches!(err, CoreError::Denied(_)),
        "expected a denial, got {err:?}"
    );
    assert!(
        err.to_string().contains("tainted"),
        "the denial must name the taint constraint, got: {err}"
    );
}

#[tokio::test]
async fn a_fact_beyond_the_peers_max_hops_is_refused() {
    let fx = fixture().await;
    let err = fx
        .endpoint
        .emit_forwarded_fact(fact(&fx, Provenance::from_origin(Origin::Adapter), 8))
        .expect_err("max_hops must survive the hub-proxy re-emit path");
    assert!(
        matches!(err, CoreError::Denied(_)),
        "expected a denial, got {err:?}"
    );
    assert!(
        err.to_string().contains("max_hops"),
        "the denial must name the hop constraint, got: {err}"
    );
}

#[tokio::test]
async fn the_peers_rate_limit_is_enforced_on_the_hub_proxy_path() {
    let fx = fixture().await;
    let clean = Provenance::from_origin(Origin::Adapter);

    fx.endpoint
        .emit_forwarded_fact(fact(&fx, clean, 1))
        .expect("the first fact inside the window is allowed");
    let err = fx
        .endpoint
        .emit_forwarded_fact(fact(&fx, clean, 1))
        .expect_err("the peer's max_rate must be enforced on this path too");
    assert!(
        matches!(err, CoreError::RateLimited { .. }),
        "expected a rate-limit refusal, got {err:?}"
    );
}
