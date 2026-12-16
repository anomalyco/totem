//! End-to-end two-bus federation tests for `wrath-adapter-federation`.
//!
//! Boots two independent `wrath-core` `EventBus` instances (Hub + Edge) bridged
//! over a live local WebSocket connection (and tests the pluggable in-memory
//! transport), verifying:
//! (a) Edge sensor Fact arrives on Hub under its remapped Path with an authoritative local ThingId;
//! (b) Hub Request travels to Edge, executes locally, and correlated Response returns to Hub;
//! (c) Bidirectional overlapping Routes never infinite-loop (`visited_buses` stops echoes at hop 1);
//! (d) Compromised Edge peer spoofing outside its `/edge/node-1/**` Grant is rejected by Hub;
//! (e) Disconnect + automatic reconnect cleanly resyncs retained Thing states;
//! (f) Raw wire loop injection (`visited_buses` already containing Hub's bus_id) is dropped immediately;
//! (g) Untrusted peer provenance tainting & live `GrantEpoch` revocation terminate the WS immediately;
//! (h) Pluggable `InMemoryTransport` bridges two buses identically without sockets;
//! (i) Security regressions: wire `thing_id` spoofing rejected, non-loopback `ws://` rejected,
//!     unsolicited correlation responses dropped, causality/deadlines clamped, and fail-closed
//!     `default_peer_rule = None`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, AUTHORIZATION};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use wrath_adapter_federation::{
    run_bridge_session, BridgeConfig, BridgeMetrics, BusEndpoint, EdgeConnectionState,
    FederationEdgeAdapter, FederationEdgeConfig, FederationError, FederationFrame,
    FederationHubAdapter, FederationHubConfig, InMemoryTransport, PathPrefixMap, PeerConnector,
    PeerMountRule, PeerTrustLevel, PeerTrustPolicy, ReconnectPolicy, TungsteniteWsConnector,
    DEFAULT_FEDERATION_WS_PATH, FEDERATION_PROTOCOL_VERSION,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, BusId, Causality,
    CoreError, CorrelationId, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Provenance, Route,
    RouteFilter, Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor, ThingId,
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

fn register_test_schemas(bus: &EventBus) {
    let schemas = [
        Schema::new(
            schema("telemetry.temp@1"),
            json!({ "type": "object", "required": ["celsius"] }),
        )
        .with_retained(true),
        Schema::new(schema("actuator.set@1"), json!({ "type": "object" })),
        Schema::new(schema("actuator.state@1"), json!({ "type": "object" })),
        Schema::new(schema("telemetry.ping@1"), json!({ "type": "object" })),
        Schema::new(schema("config.mode@1"), json!({ "type": "object" })),
        Schema::new(schema("override@1"), json!({ "type": "object" })),
        Schema::new(schema("contact@1"), json!({ "type": "object" })),
    ];
    for desc in schemas {
        bus.schemas().register(desc).unwrap();
    }
}

/// Grants a principal Emit, Receive, and Request on `glob` for all schemas.
fn grant_full_subtree(bus: &EventBus, who: &PrincipalId, glob: PathGlob) {
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                who.clone(),
                action,
                GrantTarget::PathGlob(glob.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
}

/// Helper adapter on Edge that handles incoming Requests on `/local/actuator-1`
/// and emits a correlated Response.
struct EdgeActuatorAdapter {
    manifest: AdapterManifest,
    target_path: Path,
}

impl EdgeActuatorAdapter {
    fn new(target_path: Path) -> Self {
        let prin = principal("/adapters/edge-actuator");
        let manifest = AdapterManifest {
            name: "edge-actuator".to_string(),
            version: "0.1.0".to_string(),
            principal: prin.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/local"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("actuator.state@1")],
            schemas_accepted: vec![schema("actuator.set@1")],
            bus_grants: vec![
                Grant::new(
                    prin.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(pg("/local/**")),
                    SchemaPattern::Exact(schema("actuator.set@1")),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    prin,
                    BusAction::Emit,
                    GrantTarget::PathGlob(pg("/local/**")),
                    SchemaPattern::Exact(schema("actuator.state@1")),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: Vec::new(),
        };
        Self {
            manifest,
            target_path,
        }
    }
}

#[async_trait]
impl Adapter for EdgeActuatorAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(self.target_path.clone()),
                SchemaPattern::Exact(schema("actuator.set@1")),
            )
            .with_retained(false),
            DeliveryClass::Latest { capacity: 32 },
        );

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let req = delivery.event;
                    if matches!(req.kind, EventKind::Request { .. }) {
                        let target_level = req.payload["level"].as_u64().unwrap_or(0);
                        let resp = Event::response_to(
                            &req,
                            schema("actuator.state@1"),
                            json!({
                                "applied_level": target_level,
                                "executed_on_bus": ctx.bus_id().as_str(),
                            }),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp);
                    }
                }
            }
        }
        Ok(())
    }
}

async fn wait_edge_connected(
    rx: &mut watch::Receiver<EdgeConnectionState>,
    min_session: u64,
) -> (BusId, u64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let EdgeConnectionState::Connected {
                hub_bus_id,
                session_number,
                ..
            } = rx.borrow().clone()
            {
                if session_number >= min_session {
                    return (hub_bus_id, session_number);
                }
            }
            rx.changed().await.expect("edge state channel closed");
        }
    })
    .await
    .expect("timed out waiting for edge to connect")
}

async fn wait_edge_disconnected(rx: &mut watch::Receiver<EdgeConnectionState>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                *rx.borrow(),
                EdgeConnectionState::Disconnected | EdgeConnectionState::Connecting
            ) {
                return;
            }
            rx.changed().await.expect("edge state channel closed");
        }
    })
    .await
    .expect("timed out waiting for edge to disconnect");
}

async fn wait_hub_peers(rx: &mut watch::Receiver<usize>, expected: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if *rx.borrow() == expected {
                return;
            }
            rx.changed().await.expect("hub peer count channel closed");
        }
    })
    .await
    .expect("timed out waiting for hub peer count");
}

/// Boots Hub + Edge over a live local WebSocket and returns all handles for tests.
struct LiveFederationHarness {
    hub_bus: Arc<EventBus>,
    hub_sup: Arc<Supervisor>,
    hub_adapter: Arc<FederationHubAdapter>,
    hub_addr: SocketAddr,
    edge_bus: Arc<EventBus>,
    edge_sup: Arc<Supervisor>,
    edge_adapter: Arc<FederationEdgeAdapter>,
    peer_principal: PrincipalId,
    hub_config: FederationHubConfig,
}

impl LiveFederationHarness {
    async fn boot() -> Self {
        let hub_bus = EventBus::new("hub-main");
        let edge_bus = EventBus::new("edge-node-1");

        register_test_schemas(&hub_bus);
        register_test_schemas(&edge_bus);

        let peer_principal = principal("/peers/node-1");
        grant_full_subtree(&hub_bus, &peer_principal, pg("/edge/node-1/**"));

        let token = hub_bus
            .grants()
            .mint_stream_token(
                &peer_principal,
                GrantTarget::PathGlob(pg("/edge/node-1/**")),
                SchemaPattern::Any,
                3600,
            )
            .unwrap();
        let bearer_token = token.encode_bearer().unwrap();

        let hub_config = FederationHubConfig::default().with_peer_rule(
            peer_principal.clone(),
            PeerMountRule::paired_mount(p("/edge/node-1")),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = listener.local_addr().unwrap();
        let hub_adapter =
            Arc::new(FederationHubAdapter::with_listener(listener, hub_config.clone()).unwrap());
        let hub_sup = Supervisor::new(Arc::clone(&hub_bus));
        hub_sup
            .start_root_adapter(Arc::clone(&hub_adapter) as Arc<dyn Adapter>)
            .unwrap();

        let ws_url = format!("ws://{hub_addr}{DEFAULT_FEDERATION_WS_PATH}");
        let edge_config =
            FederationEdgeConfig::new(PathPrefixMap::parse("/local", "/edge/node-1").unwrap())
                .with_reconnect(ReconnectPolicy {
                    initial_backoff: Duration::from_millis(30),
                    max_backoff: Duration::from_millis(120),
                    backoff_multiplier: 2,
                });
        let edge_adapter = Arc::new(FederationEdgeAdapter::new(
            ws_url,
            bearer_token,
            edge_config,
        ));
        let edge_sup = Supervisor::new(Arc::clone(&edge_bus));
        edge_sup
            .start_root_adapter(Arc::clone(&edge_adapter) as Arc<dyn Adapter>)
            .unwrap();

        let mut edge_state = edge_adapter.state_watcher();
        let (connected_hub_id, session_num) = wait_edge_connected(&mut edge_state, 1).await;
        assert_eq!(connected_hub_id, BusId::new("hub-main"));
        assert_eq!(session_num, 1);

        let mut hub_peers = hub_adapter.connected_peers_watcher();
        wait_hub_peers(&mut hub_peers, 1).await;

        Self {
            hub_bus,
            hub_sup,
            hub_adapter,
            hub_addr,
            edge_bus,
            edge_sup,
            edge_adapter,
            peer_principal,
            hub_config,
        }
    }

    fn shutdown(self) {
        self.edge_sup.shutdown_all();
        self.hub_sup.shutdown_all();
    }
}

#[tokio::test]
async fn e2e_a_edge_sensor_event_arrives_on_hub_under_remapped_path() {
    let harness = LiveFederationHarness::boot().await;

    // Subscribe a Hub consumer to /edge/node-1/**.
    let hub_reader = principal("/adapters/hub-dashboard");
    grant_full_subtree(&harness.hub_bus, &hub_reader, pg("/edge/node-1/**"));
    let hub_sub = harness.hub_bus.subscribe(Route::new(
        hub_reader,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(pg("/edge/node-1/**")),
            SchemaPattern::Exact(schema("telemetry.temp@1")),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 32 },
    ));

    // Register sensor on Edge at /local/sensors/garage-temp and emit a Fact.
    let sensor_principal = principal("/adapters/edge-sensor");
    grant_full_subtree(&harness.edge_bus, &sensor_principal, pg("/local/**"));
    let sensor_tid = harness
        .edge_bus
        .paths()
        .register(
            p("/local/sensors/garage-temp"),
            vec![schema("telemetry.temp@1")],
            Vec::new(),
        )
        .unwrap();

    let ev = Event::fact(
        sensor_tid,
        p("/local/sensors/garage-temp"),
        schema("telemetry.temp@1"),
        json!({ "celsius": 22.4 }),
        sensor_principal,
        Origin::Adapter,
    );
    harness.edge_bus.emit(ev).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(3), hub_sub.recv())
        .await
        .expect("timed out waiting for federated sensor event on hub")
        .expect("hub subscription closed");

    assert_eq!(received.event.path.as_str(), "/edge/node-1/sensors/garage-temp");
    assert_eq!(received.event.schema, schema("telemetry.temp@1"));
    assert_eq!(received.event.payload, json!({ "celsius": 22.4 }));
    // Invariant 1 (owner-fact rule): the Hub's auto-registered proxy Thing is owned by the Hub
    // federation adapter, so only that adapter may emit a Fact on it. The forwarded Fact is
    // re-emitted through the Hub adapter after re-verifying the peer's live session epoch,
    // token scope, and own Emit grants — so the emitter is the proxy Thing's owner, never the
    // peer's own (or any peer-asserted) principal.
    assert_eq!(
        received.event.emitter,
        harness.hub_adapter.manifest().principal
    );
    assert_ne!(received.event.emitter, harness.peer_principal);
    assert_ne!(received.event.emitter, principal("/adapters/edge-sensor"));
    // Hub MUST mint/resolve its own local proxy ThingId, never trusting Edge's wire ThingId.
    let hub_resolved_tid = harness
        .hub_bus
        .paths()
        .resolve(&p("/edge/node-1/sensors/garage-temp"))
        .expect("hub must have registered local proxy Thing");
    assert_eq!(received.event.thing_id, hub_resolved_tid);
    assert_ne!(hub_resolved_tid, sensor_tid);

    assert!(received
        .event
        .causality
        .visited_buses
        .contains(&BusId::new("edge-node-1")));
    assert!(received
        .event
        .causality
        .visited_buses
        .contains(&BusId::new("hub-main")));

    harness.shutdown();
}

#[tokio::test]
async fn e2e_b_hub_request_travels_to_edge_and_correlated_response_returns_to_hub() {
    let harness = LiveFederationHarness::boot().await;

    // Register local actuator Thing and handling adapter on Edge.
    let edge_actuator_path = p("/local/actuator-1");
    let edge_tid = harness
        .edge_bus
        .paths()
        .register(
            edge_actuator_path.clone(),
            vec![schema("actuator.state@1")],
            vec![schema("actuator.set@1")],
        )
        .unwrap();
    let actuator_adapter = Arc::new(EdgeActuatorAdapter::new(edge_actuator_path));
    harness
        .edge_sup
        .start_root_adapter(actuator_adapter)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Register a Hub-side Thing with its own independent ThingId at /edge/node-1/actuator-1.
    let hub_tid = harness
        .hub_bus
        .paths()
        .register(
            p("/edge/node-1/actuator-1"),
            vec![schema("actuator.state@1")],
            vec![schema("actuator.set@1")],
        )
        .unwrap();
    assert_ne!(hub_tid, edge_tid);

    let hub_caller = principal("/principals/operator");
    harness.hub_bus.grants().register_principal(
        hub_caller.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    grant_full_subtree(&harness.hub_bus, &hub_caller, pg("/edge/node-1/**"));

    let req = Event::request(
        hub_tid,
        p("/edge/node-1/actuator-1"),
        schema("actuator.set@1"),
        json!({ "level": 75 }),
        3000,
        hub_caller,
        Origin::Human,
    );
    let expected_corr = req.correlation_id().unwrap();
    let expected_trace = req.causality.trace_id;

    let response = harness
        .hub_bus
        .request(req)
        .await
        .expect("hub request failed");

    match response.kind {
        EventKind::Response { correlation_id } => {
            assert_eq!(correlation_id, expected_corr);
        }
        other => panic!("expected correlated Response, got {other:?}"),
    }
    assert_eq!(response.path.as_str(), "/edge/node-1/actuator-1");
    assert_eq!(response.thing_id, hub_tid);
    assert_eq!(response.schema, schema("actuator.state@1"));
    assert_eq!(response.causality.trace_id, expected_trace);
    assert_eq!(response.payload["applied_level"], 75);
    assert_eq!(response.payload["executed_on_bus"], "edge-node-1");

    let edge_stats = harness.edge_adapter.metrics().snapshot();
    assert_eq!(edge_stats.requests_forwarded, 1);
    assert_eq!(edge_stats.responses_returned, 1);

    harness.shutdown();
}

#[tokio::test]
async fn e2e_c_bidirectional_routes_never_infinite_loop() {
    let harness = LiveFederationHarness::boot().await;

    // Subscribe on BOTH Hub and Edge to count every single event on the bridged subtree.
    let hub_observer = principal("/adapters/hub-observer");
    grant_full_subtree(&harness.hub_bus, &hub_observer, pg("/edge/node-1/**"));
    let hub_sub = harness.hub_bus.subscribe(Route::new(
        hub_observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(pg("/edge/node-1/**")),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 64 },
    ));

    let edge_observer = principal("/adapters/edge-observer");
    grant_full_subtree(&harness.edge_bus, &edge_observer, pg("/local/**"));
    let edge_sub = harness.edge_bus.subscribe(Route::new(
        edge_observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(pg("/local/**")), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 64 },
    ));

    // Register local Things on both buses (authoritative PathTree resolution, C1).
    let edge_loop_tid = harness
        .edge_bus
        .paths()
        .register(p("/local/loop-check"), vec![schema("telemetry.ping@1")], Vec::new())
        .unwrap();
    let hub_cfg_tid = harness
        .hub_bus
        .paths()
        .register(
            p("/edge/node-1/config-sync"),
            vec![schema("config.mode@1")],
            Vec::new(),
        )
        .unwrap();
    let _edge_cfg_tid = harness
        .edge_bus
        .paths()
        .register(p("/local/config-sync"), vec![schema("config.mode@1")], Vec::new())
        .unwrap();

    // 1. Edge emits Fact -> Hub receives ONCE -> Edge receives ONLY its original local emit (zero echoes).
    let edge_fact = Event::fact(
        edge_loop_tid,
        p("/local/loop-check"),
        schema("telemetry.ping@1"),
        json!({ "seq": 1 }),
        edge_observer.clone(),
        Origin::Adapter,
    );
    let edge_fact_id = harness.edge_bus.emit(edge_fact).unwrap();

    let edge_first = tokio::time::timeout(Duration::from_secs(2), edge_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(edge_first.event.id, edge_fact_id);

    let hub_first = tokio::time::timeout(Duration::from_secs(2), hub_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hub_first.event.id, edge_fact_id);
    assert_eq!(hub_first.event.path.as_str(), "/edge/node-1/loop-check");

    // 2. Hub emits Fact -> Edge receives ONCE -> Hub receives ONLY its original local emit (zero echoes).
    let hub_fact = Event::fact(
        hub_cfg_tid,
        p("/edge/node-1/config-sync"),
        schema("config.mode@1"),
        json!({ "mode": "quiet" }),
        hub_observer,
        Origin::Adapter,
    );
    let hub_fact_id = harness.hub_bus.emit(hub_fact).unwrap();

    let hub_second = tokio::time::timeout(Duration::from_secs(2), hub_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hub_second.event.id, hub_fact_id);

    let edge_second = tokio::time::timeout(Duration::from_secs(2), edge_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(edge_second.event.id, hub_fact_id);
    assert_eq!(edge_second.event.path.as_str(), "/local/config-sync");

    // Wait briefly and assert ZERO echoed duplicates on either bus!
    assert!(
        tokio::time::timeout(Duration::from_millis(200), hub_sub.recv())
            .await
            .is_err(),
        "Hub must not receive any echoed loop events"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), edge_sub.recv())
            .await
            .is_err(),
        "Edge must not receive any echoed loop events"
    );

    let hub_stats = harness.hub_adapter.metrics().snapshot();
    let edge_stats = harness.edge_adapter.metrics().snapshot();
    assert!(
        hub_stats.outbound_loops_suppressed >= 1,
        "Hub outbound loop suppression should have stopped edge_fact echo"
    );
    assert!(
        edge_stats.outbound_loops_suppressed >= 1,
        "Edge outbound loop suppression should have stopped hub_fact echo"
    );

    harness.shutdown();
}

#[tokio::test]
async fn e2e_d_spoofed_event_outside_edge_grant_is_rejected_by_hub_and_inbound_loop_dropped() {
    let hub_bus = EventBus::new("hub-main");
    register_test_schemas(&hub_bus);

    let peer_principal = principal("/peers/node-1");
    hub_bus.grants().register_principal(
        peer_principal.clone(),
        PrincipalKind::ExternalUntrusted,
        SubscriberClass::Standard,
    );
    grant_full_subtree(&hub_bus, &peer_principal, pg("/edge/node-1/**"));

    // Register targets on Hub so PathTree has real entries for both allowed and forbidden subtrees.
    let _other_node_tid = hub_bus
        .paths()
        .register(p("/edge/node-2/sensor"), vec![schema("telemetry.temp@1")], Vec::new())
        .unwrap();
    let _critical_tid = hub_bus
        .paths()
        .register(p("/zones/critical/override"), vec![schema("override@1")], Vec::new())
        .unwrap();
    let valid_hub_tid = hub_bus
        .paths()
        .register(
            p("/edge/node-1/valid-sensor"),
            vec![schema("telemetry.temp@1")],
            Vec::new(),
        )
        .unwrap();

    let token = hub_bus
        .grants()
        .mint_stream_token(
            &peer_principal,
            GrantTarget::PathGlob(pg("/edge/node-1/**")),
            SchemaPattern::Any,
            3600,
        )
        .unwrap();
    let bearer = token.encode_bearer().unwrap();

    // Observer subscribed to EVERYTHING (/**) on Hub.
    let audit_principal = principal("/adapters/hub-audit");
    grant_full_subtree(&hub_bus, &audit_principal, pg("/**"));
    let audit_sub = hub_bus.subscribe(Route::observer(
        audit_principal,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(pg("/**")), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 64 },
    ));

    let hub_config = FederationHubConfig::default().with_peer_rule(
        peer_principal.clone(),
        PeerMountRule::untrusted_mount(p("/edge/node-1")),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_adapter =
        Arc::new(FederationHubAdapter::with_listener(listener, hub_config).unwrap());
    let hub_sup = Supervisor::new(Arc::clone(&hub_bus));
    hub_sup
        .start_root_adapter(Arc::clone(&hub_adapter) as Arc<dyn Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Connect a raw WebSocket client acting as a compromised Edge node holding node-1's token.
    let url = format!("ws://{addr}{DEFAULT_FEDERATION_WS_PATH}");
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    // Complete Hello / Welcome handshake.
    let hello = FederationFrame::Hello {
        protocol_version: FEDERATION_PROTOCOL_VERSION,
        bus_id: BusId::new("compromised-edge-1"),
        requested_mount: Some(p("/edge/node-1")),
        resync_retained: false,
    };
    sink.send(Message::Text(hello.encode_text().unwrap().into()))
        .await
        .unwrap();

    let welcome_msg = stream.next().await.unwrap().unwrap();
    let welcome = FederationFrame::decode_text(welcome_msg.to_text().unwrap()).unwrap();
    assert!(matches!(welcome, FederationFrame::Welcome { .. }));

    // 1. Spoof attempt #1: emit to another node's subtree (/edge/node-2/sensor).
    let spoof_other_node = Event::fact(
        ThingId::mint(),
        p("/edge/node-2/sensor"),
        schema("telemetry.temp@1"),
        json!({ "celsius": 999.0 }),
        principal("/principals/root"),
        Origin::Human,
    );
    sink.send(Message::Text(
        FederationFrame::event(spoof_other_node)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    let err_frame_1 = FederationFrame::decode_text(
        stream.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    assert!(
        matches!(err_frame_1, FederationFrame::Error { ref code, fatal: false, .. } if code == "denied"),
        "expected non-fatal denied error for cross-subtree spoof, got {err_frame_1:?}"
    );

    // 2. Spoof attempt #2: emit to /zones/critical/override.
    let spoof_system = Event::fact(
        ThingId::mint(),
        p("/zones/critical/override"),
        schema("override@1"),
        json!({ "force": true }),
        principal("/principals/root"),
        Origin::Human,
    );
    sink.send(Message::Text(
        FederationFrame::event(spoof_system)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    let err_frame_2 = FederationFrame::decode_text(
        stream.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    assert!(
        matches!(err_frame_2, FederationFrame::Error { ref code, fatal: false, .. } if code == "denied"),
        "expected non-fatal denied error for system spoof, got {err_frame_2:?}"
    );

    // 3. Direct wire loop injection (Invariant #2): send an event inside /edge/node-1/**
    //    whose visited_buses ALREADY contains "hub-main". Must be dropped immediately!
    let mut looping_causality = Causality::root();
    looping_causality.visited_buses.push(BusId::new("hub-main"));
    let looping_event = Event::fact(
        ThingId::mint(),
        p("/edge/node-1/valid-sensor"),
        schema("telemetry.temp@1"),
        json!({ "celsius": 1.0 }),
        peer_principal.clone(),
        Origin::Adapter,
    )
    .with_causality(looping_causality);
    sink.send(Message::Text(
        FederationFrame::event(looping_event)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    // 4. Legitimate event inside /edge/node-1/** from the same peer MUST succeed,
    //    with emitter overwritten to /peers/node-1, authoritative local ThingId, and untrusted provenance tainted!
    let valid_event = Event::fact(
        ThingId::mint(), // Wire ThingId must be ignored in favor of Hub's authoritative `valid_hub_tid`!
        p("/edge/node-1/valid-sensor"),
        schema("telemetry.temp@1"),
        json!({ "celsius": 21.0 }),
        principal("/principals/root"),
        Origin::Human,
    );
    let valid_id = valid_event.id;
    sink.send(Message::Text(
        FederationFrame::event(valid_event)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    // The ONLY event that should ever reach the Hub audit subscriber is `valid_event`!
    let delivered = tokio::time::timeout(Duration::from_secs(2), audit_sub.recv())
        .await
        .expect("expected valid event on hub")
        .unwrap();
    assert_eq!(delivered.event.id, valid_id);
    assert_eq!(delivered.event.path.as_str(), "/edge/node-1/valid-sensor");
    assert_eq!(delivered.event.thing_id, valid_hub_tid);
    assert_eq!(delivered.event.emitter, peer_principal);
    assert_eq!(delivered.event.provenance().origin, Origin::ExternalUntrusted);
    assert!(delivered.event.provenance().tainted_by_external);

    assert!(
        tokio::time::timeout(Duration::from_millis(150), audit_sub.recv())
            .await
            .is_err(),
        "no spoofed or looping events may reach Hub bus"
    );

    let stats = hub_adapter.metrics().snapshot();
    assert_eq!(stats.inbound_denied, 2);
    assert_eq!(stats.inbound_loops_dropped, 1);
    assert_eq!(stats.inbound_accepted, 1);

    // 5. GrantEpoch revocation: revoking peer's grants immediately terminates the WS!
    hub_bus
        .grants()
        .revoke_all_for_principal(&peer_principal, &PrincipalId::root())
        .unwrap();

    let revoke_msg = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("expected immediate epoch revocation notice")
        .unwrap()
        .unwrap();
    let revoke_frame = FederationFrame::decode_text(revoke_msg.to_text().unwrap()).unwrap();
    assert!(
        matches!(revoke_frame, FederationFrame::Error { ref code, fatal: true, .. } if code == "epoch_revoked"),
        "expected fatal epoch_revoked error, got {revoke_frame:?}"
    );

    // Subsequent reconnect attempt with the revoked token must fail HTTP 401 Unauthorized.
    let mut retry_req = format!("ws://{addr}{DEFAULT_FEDERATION_WS_PATH}")
        .into_client_request()
        .unwrap();
    retry_req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );
    assert!(
        tokio_tungstenite::connect_async(retry_req).await.is_err(),
        "revoked capability token must be rejected on reconnect"
    );

    hub_sup.shutdown_all();
}

#[tokio::test]
async fn e2e_e_disconnect_and_reconnect_resyncs_retained_state() {
    let harness = LiveFederationHarness::boot().await;

    let hub_reader = principal("/adapters/hub-state-watcher");
    grant_full_subtree(&harness.hub_bus, &hub_reader, pg("/edge/node-1/**"));
    let hub_sub = harness.hub_bus.subscribe(Route::new(
        hub_reader,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(pg("/edge/node-1/**")),
            SchemaPattern::Exact(schema("telemetry.temp@1")),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 64 },
    ));

    let edge_sensor = principal("/adapters/edge-sensor");
    grant_full_subtree(&harness.edge_bus, &edge_sensor, pg("/local/**"));

    let sensor_1_tid = harness
        .edge_bus
        .paths()
        .register(
            p("/local/sensor-1"),
            vec![schema("telemetry.temp@1")],
            Vec::new(),
        )
        .unwrap();

    // 1. Emit initial retained state while connected.
    harness
        .edge_bus
        .emit(Event::fact(
            sensor_1_tid,
            p("/local/sensor-1"),
            schema("telemetry.temp@1"),
            json!({ "celsius": 20.0 }),
            edge_sensor.clone(),
            Origin::Adapter,
        ))
        .unwrap();

    let first = tokio::time::timeout(Duration::from_secs(3), hub_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.event.path.as_str(), "/edge/node-1/sensor-1");
    assert_eq!(first.event.payload, json!({ "celsius": 20.0 }));

    // 2. Simulate LAN/WAN blip by stopping the Hub federation adapter.
    let mut edge_state = harness.edge_adapter.state_watcher();
    let hub_adapter_principal = harness.hub_adapter.manifest().principal.clone();
    assert!(harness.hub_sup.stop_adapter(&hub_adapter_principal));
    wait_edge_disconnected(&mut edge_state).await;

    // 3. Emit updated retained state on Edge WHILE disconnected, plus a brand-new Thing.
    harness
        .edge_bus
        .emit(Event::fact(
            sensor_1_tid,
            p("/local/sensor-1"),
            schema("telemetry.temp@1"),
            json!({ "celsius": 24.5 }),
            edge_sensor.clone(),
            Origin::Adapter,
        ))
        .unwrap();

    let sensor_2_tid = harness
        .edge_bus
        .paths()
        .register(
            p("/local/sensor-2"),
            vec![schema("telemetry.temp@1")],
            Vec::new(),
        )
        .unwrap();
    harness
        .edge_bus
        .emit(Event::fact(
            sensor_2_tid,
            p("/local/sensor-2"),
            schema("telemetry.temp@1"),
            json!({ "celsius": 18.8 }),
            edge_sensor,
            Origin::Adapter,
        ))
        .unwrap();

    // Hub should receive NOTHING while disconnected.
    assert!(
        tokio::time::timeout(Duration::from_millis(120), hub_sub.recv())
            .await
            .is_err(),
        "Hub must not receive events while disconnected"
    );

    // 4. Restart the Hub federation adapter on the SAME socket address.
    let rebind_listener = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match TcpListener::bind(harness.hub_addr).await {
                Ok(l) => return l,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .expect("failed to rebind hub federation address");

    let hub_adapter_2 = Arc::new(
        FederationHubAdapter::with_listener(rebind_listener, harness.hub_config.clone()).unwrap(),
    );
    harness
        .hub_sup
        .start_root_adapter(Arc::clone(&hub_adapter_2) as Arc<dyn Adapter>)
        .unwrap();

    // 5. Edge automatically reconnects (session_number == 2) and resyncs BOTH retained states!
    let (_hub_id, session_num) = wait_edge_connected(&mut edge_state, 2).await;
    assert!(session_num >= 2);

    let mut resynced = std::collections::HashMap::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(3), hub_sub.recv())
            .await
            .expect("timed out awaiting retained resync event on hub")
            .unwrap();
        resynced.insert(ev.event.path.as_str().to_string(), ev.event.payload.clone());
    }

    assert_eq!(
        resynced.get("/edge/node-1/sensor-1"),
        Some(&json!({ "celsius": 24.5 }))
    );
    assert_eq!(
        resynced.get("/edge/node-1/sensor-2"),
        Some(&json!({ "celsius": 18.8 }))
    );

    // Verify Hub's own in-memory retained cache reflects the resynced latest states
    // keyed under Hub's authoritative local proxy ThingId (NOT Edge's wire ThingId).
    let hub_sensor_1_tid = harness
        .hub_bus
        .paths()
        .resolve(&p("/edge/node-1/sensor-1"))
        .expect("hub proxy Thing for sensor-1 must exist");
    assert_ne!(hub_sensor_1_tid, sensor_1_tid);
    let hub_retained_1 = harness
        .hub_bus
        .retained_event(hub_sensor_1_tid, &schema("telemetry.temp@1"))
        .expect("hub retained cache should hold sensor-1");
    assert_eq!(hub_retained_1.payload, json!({ "celsius": 24.5 }));

    let edge_stats = harness.edge_adapter.metrics().snapshot();
    assert!(edge_stats.reconnects >= 1);
    assert!(edge_stats.resync_events_sent >= 2);

    harness.shutdown();
}

#[tokio::test]
async fn pluggable_in_memory_transport_bridges_two_buses_with_hub_side_remapping() {
    let hub_bus = EventBus::new("hub-mem");
    let edge_bus = EventBus::new("edge-mem");
    register_test_schemas(&hub_bus);
    register_test_schemas(&edge_bus);

    let hub_peer = principal("/peers/garage-edge");
    grant_full_subtree(&hub_bus, &hub_peer, pg("/edge/garage/**"));

    let edge_bridge_prin = principal("/adapters/edge-mem-bridge");
    grant_full_subtree(&edge_bus, &edge_bridge_prin, pg("/local/**"));

    let hub_tok = hub_bus
        .grants()
        .mint_stream_token(
            &hub_peer,
            GrantTarget::PathGlob(pg("/edge/garage/**")),
            SchemaPattern::Any,
            3600,
        )
        .unwrap();
    let edge_tok = edge_bus
        .grants()
        .mint_stream_token(
            &edge_bridge_prin,
            GrantTarget::PathGlob(pg("/local/**")),
            SchemaPattern::Any,
            3600,
        )
        .unwrap();

    struct ContextCapturer {
        manifest: AdapterManifest,
        tx: tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<AdapterContext>>>,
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

    let (hub_ctx_tx, hub_ctx_rx) = tokio::sync::oneshot::channel();
    let (edge_ctx_tx, edge_ctx_rx) = tokio::sync::oneshot::channel();

    let hub_sup = Supervisor::new(Arc::clone(&hub_bus));
    hub_sup
        .start_root_adapter(Arc::new(ContextCapturer {
            manifest: FederationHubAdapter::default_manifest(),
            tx: tokio::sync::Mutex::new(Some(hub_ctx_tx)),
        }))
        .unwrap();

    let edge_sup = Supervisor::new(Arc::clone(&edge_bus));
    edge_sup
        .start_root_adapter(Arc::new(ContextCapturer {
            manifest: AdapterManifest {
                name: "edge-cap".to_string(),
                version: "0.1.0".to_string(),
                principal: principal("/adapters/edge-cap"),
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: p("/local"),
                is_policy_adapter: false,
                schemas_emitted: Vec::new(),
                schemas_accepted: Vec::new(),
                bus_grants: Vec::new(),
                sandbox: Vec::new(),
            },
            tx: tokio::sync::Mutex::new(Some(edge_ctx_tx)),
        }))
        .unwrap();

    let hub_ctx = hub_ctx_rx.await.unwrap();
    let edge_ctx = edge_ctx_rx.await.unwrap();

    let hub_session = hub_ctx.open_session(&hub_tok).unwrap();
    let edge_session = edge_ctx.open_session(&edge_tok).unwrap();

    let (hub_transport, edge_transport) = InMemoryTransport::pair(64);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Hub-side remapping: Edge sends raw /local/**, Hub remaps /local -> /edge/garage!
    let hub_rule = PeerMountRule::paired_remap(p("/edge/garage"), p("/local"));
    let edge_cfg = BridgeConfig {
        path_map: PathPrefixMap::identity(),
        outbound_filter: RouteFilter::new(
            GrantTarget::PathGlob(pg("/local/**")),
            SchemaPattern::Any,
        )
        .with_retained(true),
        outbound_delivery: DeliveryClass::Latest { capacity: 64 },
        trust: PeerTrustPolicy {
            level: PeerTrustLevel::Paired,
            allow_human_origin: false,
            allowed_local_prefix: Some(p("/local")),
        },
        allow_inbound_requests: true,
        allow_outbound_requests: true,
        allow_outbound_facts: true,
        auto_register_proxy_things: false,
        max_proxy_things: 64,
        max_inflight_requests: 16,
        max_inbound_hops: 8,
        max_inbound_deadline_ms: 60_000,
    };

    let hub_metrics = Arc::new(BridgeMetrics::default());
    let edge_metrics = Arc::new(BridgeMetrics::default());

    let hub_task = tokio::spawn(run_bridge_session(
        BusEndpoint::from_session(hub_session, hub_tok, BusId::new("hub-mem"), Some(hub_ctx)),
        BusId::new("edge-mem"),
        hub_transport,
        hub_rule.into_bridge_config(),
        Arc::clone(&hub_metrics),
        shutdown_rx.clone(),
    ));
    let edge_task = tokio::spawn(run_bridge_session(
        BusEndpoint::from_session(edge_session, edge_tok, BusId::new("edge-mem"), None),
        BusId::new("hub-mem"),
        edge_transport,
        edge_cfg,
        Arc::clone(&edge_metrics),
        shutdown_rx,
    ));

    let hub_listener = principal("/adapters/hub-listener");
    grant_full_subtree(&hub_bus, &hub_listener, pg("/edge/garage/**"));
    let hub_sub = hub_bus.subscribe(Route::new(
        hub_listener,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(pg("/edge/garage/**")),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));

    tokio::time::sleep(Duration::from_millis(25)).await;

    let edge_emitter = principal("/adapters/garage-sensor");
    grant_full_subtree(&edge_bus, &edge_emitter, pg("/local/**"));
    let edge_door_tid = edge_bus
        .paths()
        .register(p("/local/door-contact"), vec![schema("contact@1")], Vec::new())
        .unwrap();
    edge_bus
        .emit(Event::fact(
            edge_door_tid,
            p("/local/door-contact"),
            schema("contact@1"),
            json!({ "closed": true }),
            edge_emitter,
            Origin::Adapter,
        ))
        .unwrap();

    let delivery = tokio::time::timeout(Duration::from_secs(2), hub_sub.recv())
        .await
        .expect("timed out waiting for hub-remapped in-memory event")
        .unwrap();
    assert_eq!(delivery.event.path.as_str(), "/edge/garage/door-contact");
    assert_eq!(delivery.event.payload, json!({ "closed": true }));
    assert_eq!(delivery.event.provenance(), Provenance::from_origin(Origin::Adapter));

    let _ = shutdown_tx.send(true);
    let _ = hub_task.await;
    let _ = edge_task.await;
    edge_sup.shutdown_all();
    hub_sup.shutdown_all();
}

/// Regression test for Fable 5.2 Critical Finding #1:
/// Wire `thing_id` is NEVER trusted or accepted as a local identity.
#[tokio::test]
async fn regression_wire_thing_id_spoofing_is_rejected_and_never_trusted() {
    let hub_bus = EventBus::new("hub-sec-1");
    register_test_schemas(&hub_bus);

    // Protected Thing on Hub outside the edge peer's subtree.
    let vault_tid = hub_bus
        .paths()
        .register(p("/zones/vault/lock"), vec![schema("telemetry.temp@1")], Vec::new())
        .unwrap();
    // Legitimate Thing registered inside the edge peer's subtree.
    let legit_sensor_tid = hub_bus
        .paths()
        .register(
            p("/edge/node-1/sensor-1"),
            vec![schema("telemetry.temp@1")],
            Vec::new(),
        )
        .unwrap();

    // Subscriber pinned directly to `vault_tid` via GrantTarget::Thing(vault_tid).
    let vault_watcher = principal("/adapters/vault-watcher");
    grant_full_subtree(&hub_bus, &vault_watcher, pg("/**"));
    let vault_sub = hub_bus.subscribe(Route::observer(
        vault_watcher,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(vault_tid), SchemaPattern::Any).with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let peer_principal = principal("/peers/node-1");
    grant_full_subtree(&hub_bus, &peer_principal, pg("/edge/node-1/**"));
    let token = hub_bus
        .grants()
        .mint_stream_token(
            &peer_principal,
            GrantTarget::PathGlob(pg("/edge/node-1/**")),
            SchemaPattern::Any,
            3600,
        )
        .unwrap();
    let bearer = token.encode_bearer().unwrap();

    // Disable proxy auto-registration so unregistered paths under /edge/node-1/** MUST reject
    // instead of ever falling back to wire `thing_id`.
    let hub_config = FederationHubConfig::default().with_peer_rule(
        peer_principal.clone(),
        PeerMountRule::paired_mount(p("/edge/node-1")).with_auto_register_proxy_things(false),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_adapter =
        Arc::new(FederationHubAdapter::with_listener(listener, hub_config).unwrap());
    let hub_sup = Supervisor::new(Arc::clone(&hub_bus));
    hub_sup
        .start_root_adapter(Arc::clone(&hub_adapter) as Arc<dyn Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    let mut req = format!("ws://{addr}{DEFAULT_FEDERATION_WS_PATH}")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    sink.send(Message::Text(
        FederationFrame::Hello {
            protocol_version: FEDERATION_PROTOCOL_VERSION,
            bus_id: BusId::new("spoofing-edge"),
            requested_mount: Some(p("/edge/node-1")),
            resync_retained: false,
        }
        .encode_text()
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _welcome = stream.next().await.unwrap().unwrap();

    // 1. Spoof wire `thing_id = vault_tid` with an unregistered path under `/edge/node-1/fake`.
    //    Must be REJECTED (never fall back to `vault_tid`!).
    let spoof_unregistered = Event::fact(
        vault_tid,
        p("/edge/node-1/fake"),
        schema("telemetry.temp@1"),
        json!({ "celsius": 66.6 }),
        peer_principal.clone(),
        Origin::Adapter,
    );
    sink.send(Message::Text(
        FederationFrame::event(spoof_unregistered)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();
    let err_1 = FederationFrame::decode_text(
        stream.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    assert!(
        matches!(err_1, FederationFrame::Error { ref code, fatal: false, .. } if code == "denied"),
        "unregistered path carrying spoofed thing_id must be rejected, got {err_1:?}"
    );

    // 2. Spoof wire `thing_id = vault_tid` with path `/zones/vault/lock` (outside peer's prefix).
    //    Must be REJECTED!
    let spoof_outside = Event::fact(
        vault_tid,
        p("/zones/vault/lock"),
        schema("telemetry.temp@1"),
        json!({ "celsius": 66.6 }),
        peer_principal.clone(),
        Origin::Adapter,
    );
    sink.send(Message::Text(
        FederationFrame::event(spoof_outside)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();
    let err_2 = FederationFrame::decode_text(
        stream.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    assert!(
        matches!(err_2, FederationFrame::Error { ref code, fatal: false, .. } if code == "denied"),
        "outside-prefix spoof must be rejected, got {err_2:?}"
    );

    // 3. Send wire `thing_id = vault_tid` on registered `/edge/node-1/sensor-1`.
    //    Hub MUST overwrite `thing_id` with authoritative `legit_sensor_tid`, never `vault_tid`!
    let sensor_watcher = principal("/adapters/sensor-watcher");
    grant_full_subtree(&hub_bus, &sensor_watcher, pg("/edge/node-1/**"));
    let sensor_sub = hub_bus.subscribe(Route::observer(
        sensor_watcher,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/edge/node-1/sensor-1")),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let spoof_registered = Event::fact(
        vault_tid,
        p("/edge/node-1/sensor-1"),
        schema("telemetry.temp@1"),
        json!({ "celsius": 23.1 }),
        peer_principal,
        Origin::Adapter,
    );
    sink.send(Message::Text(
        FederationFrame::event(spoof_registered)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    let delivered = tokio::time::timeout(Duration::from_secs(2), sensor_sub.recv())
        .await
        .expect("expected resolved event on /edge/node-1/sensor-1")
        .unwrap();
    assert_eq!(delivered.event.thing_id, legit_sensor_tid);
    assert_ne!(delivered.event.thing_id, vault_tid);

    // Vault subscriber pinned to `vault_tid` MUST receive ZERO events!
    assert!(
        tokio::time::timeout(Duration::from_millis(150), vault_sub.recv())
            .await
            .is_err(),
        "vault_tid subscriber must NEVER receive events forged by wire thing_id spoofing"
    );

    let stats = hub_adapter.metrics().snapshot();
    assert_eq!(stats.inbound_denied, 2);
    assert_eq!(stats.inbound_accepted, 1);

    hub_sup.shutdown_all();
}

/// Regression test for Fable 5.2 High Finding #2:
/// Plaintext `ws://` is refused for any non-loopback host unless explicitly opted in for tests.
#[tokio::test]
async fn regression_non_loopback_plaintext_ws_is_rejected() {
    // 1. Validating constructor rejects non-loopback plaintext ws:// immediately.
    let err = TungsteniteWsConnector::try_new(
        "ws://hub.remote.example:8443/v1/federation/ws",
        "wrath_cap_dummy",
    )
    .err()
    .expect("non-loopback ws:// must be rejected");
    assert!(matches!(err, FederationError::Auth(_)));

    // 2. Connector::connect() also enforces TLS even if constructed via ::new().
    let connector =
        TungsteniteWsConnector::new("ws://192.168.1.42:9000/v1/federation/ws", "wrath_cap_dummy");
    let connect_err = connector
        .connect()
        .await
        .err()
        .expect("connect() must refuse plaintext non-loopback ws://");
    assert!(matches!(connect_err, FederationError::Auth(_)));

    // 3. FederationEdgeAdapter fails closed instead of connecting over plaintext non-loopback ws://.
    let edge_bus = EventBus::new("edge-tls-check");
    let edge_cfg = FederationEdgeConfig::new(PathPrefixMap::parse("/local", "/edge/node-1").unwrap());
    let edge_adapter = Arc::new(FederationEdgeAdapter::new(
        "ws://10.20.30.40:9000/v1/federation/ws",
        "wrath_cap_dummy",
        edge_cfg,
    ));
    let edge_principal = edge_adapter.manifest().principal.clone();
    let edge_sup = Supervisor::new(Arc::clone(&edge_bus));
    edge_sup
        .start_root_adapter(Arc::clone(&edge_adapter) as Arc<dyn Adapter>)
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if matches!(edge_sup.status(&edge_principal), Some(AdapterStatus::Failed { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("edge adapter must fail immediately when pointed at non-loopback plaintext ws://");

    edge_sup.shutdown_all();
}

/// Regression test for Fable 5.2 Medium Finding #3:
/// - Unsolicited Responses (unknown or hijacked local correlation_id) are dropped.
/// - Inbound `hop_count` is clamped and authenticated peer identity is stamped into `visited_buses`.
/// - Inbound `deadline_ms` is clamped to the link's strict budget.
#[tokio::test]
async fn regression_unsolicited_responses_dropped_and_causality_and_deadlines_clamped() {
    let hub_bus = EventBus::new("hub-sec-3");
    register_test_schemas(&hub_bus);

    let sensor_tid = hub_bus
        .paths()
        .register(
            p("/edge/node-1/sensor-1"),
            vec![schema("telemetry.temp@1"), schema("actuator.state@1")],
            vec![schema("actuator.set@1")],
        )
        .unwrap();

    // Register a Hub-local actuator that does NOT go through federation, to prove an edge peer
    // cannot hijack a local correlation_id by guessing/sending an unsolicited Response.
    let local_actuator_tid = hub_bus
        .paths()
        .register(
            p("/edge/node-1/local-only"),
            vec![schema("actuator.state@1")],
            vec![schema("actuator.set@1")],
        )
        .unwrap();

    let peer_principal = principal("/peers/node-1");
    grant_full_subtree(&hub_bus, &peer_principal, pg("/edge/node-1/**"));
    let token = hub_bus
        .grants()
        .mint_stream_token(
            &peer_principal,
            GrantTarget::PathGlob(pg("/edge/node-1/**")),
            SchemaPattern::Any,
            3600,
        )
        .unwrap();
    let bearer = token.encode_bearer().unwrap();

    // Configure strict hop budget (max 4) and strict deadline cap (max 150ms).
    let hub_config = FederationHubConfig::default().with_peer_rule(
        peer_principal.clone(),
        PeerMountRule::paired_mount(p("/edge/node-1"))
            .with_max_inbound_hops(4)
            .with_max_inbound_deadline_ms(150),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_adapter =
        Arc::new(FederationHubAdapter::with_listener(listener, hub_config).unwrap());
    let hub_sup = Supervisor::new(Arc::clone(&hub_bus));
    hub_sup
        .start_root_adapter(Arc::clone(&hub_adapter) as Arc<dyn Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Observer on Hub to inspect clamped causality on accepted Facts.
    let observer = principal("/adapters/causality-observer");
    grant_full_subtree(&hub_bus, &observer, pg("/edge/node-1/**"));
    let obs_sub = hub_bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(pg("/edge/node-1/**")),
            SchemaPattern::Exact(schema("telemetry.temp@1")),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));

    // A silent local handler on /edge/node-1/local-only so inbound Request times out at clamped deadline.
    let silent_handler = principal("/adapters/silent-handler");
    grant_full_subtree(&hub_bus, &silent_handler, pg("/edge/node-1/**"));
    let _silent_sub = hub_bus.subscribe(Route::new(
        silent_handler,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(p("/edge/node-1/local-only")),
            SchemaPattern::Exact(schema("actuator.set@1")),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let mut req = format!("ws://{addr}{DEFAULT_FEDERATION_WS_PATH}")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    sink.send(Message::Text(
        FederationFrame::Hello {
            protocol_version: FEDERATION_PROTOCOL_VERSION,
            bus_id: BusId::new("edge-sec-3"),
            requested_mount: Some(p("/edge/node-1")),
            resync_retained: false,
        }
        .encode_text()
        .unwrap()
        .into(),
    ))
    .await
    .unwrap();
    let _welcome = stream.next().await.unwrap().unwrap();

    // 1. Send an unsolicited Response for a correlation_id never forwarded by this link.
    let mut unsolicited_resp = Event::fact(
        sensor_tid,
        p("/edge/node-1/sensor-1"),
        schema("actuator.state@1"),
        json!({ "spoofed": true }),
        peer_principal.clone(),
        Origin::Adapter,
    );
    unsolicited_resp.kind = EventKind::Response {
        correlation_id: CorrelationId::mint(),
    };
    sink.send(Message::Text(
        FederationFrame::event(unsolicited_resp)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    let err_frame = FederationFrame::decode_text(
        stream.next().await.unwrap().unwrap().to_text().unwrap(),
    )
    .unwrap();
    assert!(
        matches!(err_frame, FederationFrame::Error { ref code, fatal: false, .. } if code == "unsolicited_response"),
        "expected unsolicited_response error, got {err_frame:?}"
    );

    // 2. Send a Fact with inflated hop_count = 200 and stripped visited_buses = [].
    let mut inflated = Causality::root();
    inflated.hop_count = 200;
    inflated.visited_buses.clear();
    let fact = Event::fact(
        sensor_tid,
        p("/edge/node-1/sensor-1"),
        schema("telemetry.temp@1"),
        json!({ "celsius": 19.5 }),
        peer_principal.clone(),
        Origin::Adapter,
    )
    .with_causality(inflated);
    sink.send(Message::Text(
        FederationFrame::event(fact).encode_text().unwrap().into(),
    ))
    .await
    .unwrap();

    let delivered = tokio::time::timeout(Duration::from_secs(2), obs_sub.recv())
        .await
        .expect("expected clamped fact on hub")
        .unwrap();
    // Clamped to max_inbound_hops (4), then decremented by 1 on Hub bus dispatch -> <= 3.
    assert!(
        delivered.event.causality.hop_count <= 3,
        "expected clamped hop_count <= 3, got {}",
        delivered.event.causality.hop_count
    );
    assert!(
        delivered
            .event
            .causality
            .visited_buses
            .contains(&BusId::new("edge-sec-3")),
        "remote peer bus_id must be stamped locally"
    );
    assert!(
        delivered
            .event
            .causality
            .visited_buses
            .contains(&BusId::new("peer:/peers/node-1")),
        "authenticated peer identity must be stamped locally into visited_buses"
    );

    // 3. Send a Request with u64::MAX deadline_ms -> clamped to 150ms -> returns Timeout swiftly!
    let huge_deadline_req = Event::request(
        local_actuator_tid,
        p("/edge/node-1/local-only"),
        schema("actuator.set@1"),
        json!({ "level": 1 }),
        u64::MAX,
        peer_principal,
        Origin::Adapter,
    );
    let started = std::time::Instant::now();
    sink.send(Message::Text(
        FederationFrame::event(huge_deadline_req)
            .encode_text()
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    let timeout_msg = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("clamped deadline should have timed out quickly instead of hanging")
        .unwrap()
        .unwrap();
    let timeout_frame = FederationFrame::decode_text(timeout_msg.to_text().unwrap()).unwrap();
    assert!(
        matches!(
            timeout_frame,
            FederationFrame::Event { ref event } if matches!(event.kind, EventKind::Rejection { .. })
        ),
        "expected Timeout Rejection frame after clamped deadline, got {timeout_frame:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "clamped 150ms deadline took too long: {:?}",
        started.elapsed()
    );

    let stats = hub_adapter.metrics().snapshot();
    assert_eq!(stats.unsolicited_responses_dropped, 1);

    hub_sup.shutdown_all();
}

/// Regression test for Fable 5.2 Medium Finding #3:
/// `FederationHubConfig::default()` sets `default_peer_rule: None` (fails closed with 403 Forbidden).
#[tokio::test]
async fn regression_default_peer_rule_fails_closed_with_forbidden() {
    let hub_bus = EventBus::new("hub-fail-closed");
    let peer_principal = principal("/peers/unconfigured-node");
    grant_full_subtree(&hub_bus, &peer_principal, pg("/edge/unconfigured/**"));

    let token = hub_bus
        .grants()
        .mint_stream_token(
            &peer_principal,
            GrantTarget::PathGlob(pg("/edge/unconfigured/**")),
            SchemaPattern::Any,
            3600,
        )
        .unwrap();
    let bearer = token.encode_bearer().unwrap();

    // Default config MUST have default_peer_rule == None!
    let hub_config = FederationHubConfig::default();
    assert!(hub_config.default_peer_rule.is_none());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_adapter =
        Arc::new(FederationHubAdapter::with_listener(listener, hub_config).unwrap());
    let hub_sup = Supervisor::new(Arc::clone(&hub_bus));
    hub_sup
        .start_root_adapter(Arc::clone(&hub_adapter) as Arc<dyn Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    let mut req = format!("ws://{addr}{DEFAULT_FEDERATION_WS_PATH}")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );

    let err = tokio_tungstenite::connect_async(req)
        .await
        .expect_err("unconfigured peer must be rejected when default_peer_rule is None");
    match err {
        WsError::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 403);
        }
        other => panic!("expected HTTP 403 Forbidden, got {other:?}"),
    }

    hub_sup.shutdown_all();
}
