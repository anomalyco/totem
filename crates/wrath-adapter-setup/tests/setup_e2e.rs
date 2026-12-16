//! End-to-end tests for the guided setup flows adapter.
//!
//! Each test boots a real `wrath-core` `EventBus` + `Supervisor`, a removable `VaultAdapter`
//! sharing one `VaultStore`, and the `SetupAdapter`. Discovery is simulated by emitting real
//! `discovery.found@1` / `discovery.lost@1` facts; hardware pairing is exercised either through
//! a loopback `axum` mock Hue bridge (`RealHuePairer`) or a recording mock `LutronPairer`.
//!
//! All addresses are RFC 5737 documentation ranges, loopback or RFC 1918 examples.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use wrath_adapter_discovery::schemas::{all_discovery_schemas, discovery_found, discovery_lost};
use wrath_adapter_discovery::{
    CatalogMatch, DiscoveryFoundPayload, DiscoveryLostPayload, DiscoveryTransport, LostReason,
};
use wrath_adapter_hue::{HueCredentials, HuePairingConfig};
use wrath_adapter_lutron::{LapPairingConfig, LutronPairingBundle};
use wrath_adapter_setup::{
    all_setup_schemas, instance_secret_name, schema_flow_candidate, schema_flow_completed,
    schema_flow_list, schema_flow_list_response, schema_flow_start, schema_flow_state,
    schema_flow_step, vault_handle, HuePairer, LutronPairer, SetupAdapter, SetupAdapterConfig,
    SetupFlowErrorPayload, SetupFlowKind, SetupFlowListResponse, SetupFlowSnapshot,
    SetupFlowStatus, ESPHOME_ENCRYPTION_KEY_SECRET_NAME, ESPHOME_SECRET_PREFIX, HA_SECRET_PREFIX,
    HA_TOKEN_SECRET_NAME, HUE_ADAPTER_ID, HUE_APPLICATION_KEY_SECRET_NAME,
    HUE_CLIENT_KEY_SECRET_NAME, HUE_SECRET_PREFIX, INVALID_LIST_REQUEST, INVALID_SECRET_HANDLE,
    INVALID_START_REQUEST, INVALID_STEP_REQUEST, LUTRON_CA_SECRET_NAME,
    LUTRON_CLIENT_CERT_SECRET_NAME, LUTRON_CLIENT_KEY_SECRET_NAME, LUTRON_SECRET_PREFIX,
    MQTT_PASSWORD_SECRET_NAME, MQTT_SECRET_PREFIX, SECRET_ALREADY_EXISTS, VAULT_UNAVAILABLE,
};
use wrath_adapter_vault::{
    EgressBroker, OAuthBroker, SecretEntry, SecretKind, SecretValue, VaultAdapter, VaultStore,
};
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, SchemaName, SchemaPattern,
    SubscriberClass, Subscription, Supervisor, ThingId,
};
const SETUP_PREFIX: &str = "/adapters/setup";
const DISCOVERY_PREFIX: &str = "/adapters/discovery";

const HUE_APPLICATION_KEY: &str = "mock-hue-application-key-9f2c";
const HUE_CLIENT_KEY: &str = "mockHueClientKey0000000000000001";
const HA_TOKEN: &str = "mock-ha-long-lived-token-5d8e";
const HOMEKIT_SETUP_CODE: &str = "482-19-736";
const NOISE_PSK: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

// ---------------------------------------------------------------------------------------------
// Rig
// ---------------------------------------------------------------------------------------------

struct Rig {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    discovery_thing: ThingId,
    discovery_principal: PrincipalId,
    storage_probe: Subscription,
}

fn root() -> PrincipalId {
    PrincipalId::root()
}

fn setup_principal() -> PrincipalId {
    PrincipalId::new(SETUP_PREFIX).expect("static setup principal")
}

/// Grants a non-root principal the ability to request setup schemas and receive the answer.
fn authorize(bus: &EventBus, principal: &PrincipalId) {
    bus.grants().register_principal(
        principal.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    for action in [BusAction::Request, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                principal.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root(),
            ))
            .expect("principal grant");
    }
}

async fn boot(vault: Option<Arc<VaultStore>>, lutron_pairer: Arc<dyn LutronPairer>) -> Rig {
    boot_with(SetupAdapterConfig::default(), vault, lutron_pairer).await
}

async fn boot_with(
    mut config: SetupAdapterConfig,
    vault: Option<Arc<VaultStore>>,
    lutron_pairer: Arc<dyn LutronPairer>,
) -> Rig {
    let bus = EventBus::new(format!("setup-e2e-{}", uuid::Uuid::now_v7()));
    let supervisor = Supervisor::new(Arc::clone(&bus));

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
                root(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root(),
            ))
            .expect("root grant");
    }

    // Discovery schemas exist whether or not the discovery adapter runs (the setup adapter
    // matches them by SchemaPattern only).
    for schema in all_discovery_schemas() {
        bus.schemas().register(schema).expect("discovery schema");
    }

    if let Some(store) = vault.clone() {
        let vault_adapter = VaultAdapter::new(
            Arc::clone(&store),
            Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
            Arc::new(EgressBroker::new(Arc::clone(&store))),
        );
        supervisor
            .start_root_adapter(Arc::new(vault_adapter))
            .expect("vault adapter starts");
    }

    if let Some(store) = vault.clone() {
        config = config.with_vault(store);
    }
    config = config.with_lutron_pairer(lutron_pairer);
    let setup = Arc::new(SetupAdapter::new(config));
    supervisor
        .start_root_adapter(setup.clone())
        .expect("setup adapter starts");

    tokio::time::timeout(Duration::from_secs(5), setup.wait_ready())
        .await
        .expect("setup adapter becomes ready")
        .expect("setup adapter ready");

    let discovery_path = Path::new(DISCOVERY_PREFIX).expect("static discovery path");
    let discovery_thing = bus
        .paths()
        .register(discovery_path, vec![discovery_found()], Vec::new())
        .expect("discovery thing registers");

    // The discovery adapter's own principal is the only trusted discovery source.
    let discovery_principal = PrincipalId::new(DISCOVERY_PREFIX).expect("discovery principal");
    bus.grants().register_principal(
        discovery_principal.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    bus.grants()
        .add_grant(Grant::new(
            discovery_principal.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root(),
        ))
        .expect("discovery emit grant");

    // A Storage-class probe proves `setup.flow.step@1` never reaches persistence adapters.
    let probe_principal = PrincipalId::new("/recorders/probe").expect("probe principal");
    bus.grants().register_principal(
        probe_principal.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Storage,
    );
    bus.grants()
        .add_grant(Grant::new(
            probe_principal.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root(),
        ))
        .expect("probe receive grant");
    let storage_probe = bus.subscribe(Route::observer(
        probe_principal,
        SubscriberClass::Storage,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 4096 },
    ));

    Rig {
        bus,
        supervisor,
        discovery_thing,
        discovery_principal,
        storage_probe,
    }
}

impl Rig {
    fn drain_storage(&self) -> Vec<Event> {
        let mut drained = Vec::new();
        while let Some(delivery) = self.storage_probe.try_recv() {
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            drained.push(delivery.event);
        }
        drained
    }

    /// Stops the setup adapter through the supervisor (the real shutdown path).
    fn stop_setup(&self) -> bool {
        self.supervisor.stop_adapter(&setup_principal())
    }
}

// ---------------------------------------------------------------------------------------------
// Event helpers
// ---------------------------------------------------------------------------------------------

async fn request(rig: &Rig, schema: SchemaName, payload: Value) -> Event {
    request_as(rig, &root(), schema, payload).await
}

async fn request_as(
    rig: &Rig,
    principal: &PrincipalId,
    schema: SchemaName,
    payload: Value,
) -> Event {
    let event = setup_request(rig, principal, schema, payload, 10_000);
    let response = tokio::time::timeout(Duration::from_secs(10), rig.bus.request(event))
        .await
        .expect("setup request completed")
        .expect("setup request round-tripped");
    assert!(
        !matches!(response.kind, EventKind::Rejection { .. }),
        "setup request was rejected: {:?}",
        response.payload
    );
    response
}

fn setup_request(
    rig: &Rig,
    principal: &PrincipalId,
    schema: SchemaName,
    payload: Value,
    deadline_ms: u64,
) -> Event {
    let path = Path::new(SETUP_PREFIX).expect("static setup path");
    let thing_id = rig
        .bus
        .paths()
        .resolve(&path)
        .expect("setup prefix is mounted");
    Event::request(
        thing_id,
        path,
        schema,
        payload,
        deadline_ms,
        principal.clone(),
        Origin::Human,
    )
}

async fn list(rig: &Rig) -> SetupFlowListResponse {
    let response = request(rig, schema_flow_list(), json!({})).await;
    assert_eq!(response.schema, schema_flow_list_response());
    serde_json::from_value(response.payload).expect("list response payload")
}

async fn start_flow(
    rig: &Rig,
    kind: SetupFlowKind,
    candidate_fingerprint: Option<&str>,
) -> SetupFlowSnapshot {
    let payload = match candidate_fingerprint {
        Some(fingerprint) => json!({
            "flow_kind": kind,
            "candidate_fingerprint": fingerprint,
        }),
        None => json!({ "flow_kind": kind }),
    };
    let response = request(rig, schema_flow_start(), payload).await;
    assert_eq!(response.schema, schema_flow_state());
    let snapshot: SetupFlowSnapshot =
        serde_json::from_value(response.payload).expect("start response is a snapshot");
    assert_eq!(snapshot.flow_kind, kind);
    assert_eq!(snapshot.status, SetupFlowStatus::AwaitingInput);
    snapshot
}

async fn submit(rig: &Rig, flow_id: &str, inputs: Value) -> SetupFlowSnapshot {
    let response = request(
        rig,
        schema_flow_step(),
        json!({ "flow_id": flow_id, "action": "submit", "inputs": inputs }),
    )
    .await;
    assert_eq!(response.schema, schema_flow_state());
    serde_json::from_value(response.payload).expect("step response is a snapshot")
}

async fn wait_for_candidates(rig: &Rig, expected: usize) -> SetupFlowListResponse {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let response = list(rig).await;
        if response.discovered_candidates.len() >= expected {
            return response;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {expected} candidates, saw {}",
            response.discovered_candidates.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------------------------
// Discovery fixtures
// ---------------------------------------------------------------------------------------------

fn matched(adapter_id: &str, display_name: &str) -> CatalogMatch {
    CatalogMatch {
        adapter_id: adapter_id.to_string(),
        rule_name: "test-rule".to_string(),
        display_name: display_name.to_string(),
        third_party: false,
    }
}

fn found_payload(
    fingerprint: &str,
    service_type: &str,
    instance_name: &str,
    adapter_id: &str,
    display_name: &str,
    address: &str,
    port: Option<u16>,
) -> DiscoveryFoundPayload {
    let now = chrono::Utc::now();
    DiscoveryFoundPayload {
        fingerprint: fingerprint.to_string(),
        transport: DiscoveryTransport::Mdns,
        scope: "local".to_string(),
        service_type: service_type.to_string(),
        instance_name: instance_name.to_string(),
        host: Some(format!("{instance_name}.local")),
        addresses: vec![address.to_string()],
        port,
        location: None,
        properties: Default::default(),
        ttl_secs: 120,
        first_seen: now,
        last_seen: now,
        expires_at: now + chrono::Duration::seconds(120),
        matched_adapters: vec![matched(adapter_id, display_name)],
    }
}

async fn emit_found(rig: &Rig, payload: &DiscoveryFoundPayload) {
    emit_found_at(
        rig,
        Path::new(DISCOVERY_PREFIX).expect("static path"),
        payload,
    )
    .await;
}

async fn emit_found_at(rig: &Rig, path: Path, payload: &DiscoveryFoundPayload) {
    let thing_id = rig
        .bus
        .paths()
        .resolve(&path)
        .expect("discovery path is mounted");
    let event = Event::fact(
        thing_id,
        path,
        discovery_found(),
        serde_json::to_value(payload).expect("payload json"),
        rig.discovery_principal.clone(),
        Origin::ExternalUntrusted,
    );
    rig.bus.emit(event).expect("discovery.found@1 emitted");
}

async fn emit_found_from(rig: &Rig, emitter: &PrincipalId, payload: &DiscoveryFoundPayload) {
    let path = Path::new(DISCOVERY_PREFIX).expect("static path");
    let thing_id = rig
        .bus
        .paths()
        .resolve(&path)
        .expect("discovery path is mounted");
    let event = Event::fact(
        thing_id,
        path,
        discovery_found(),
        serde_json::to_value(payload).expect("payload json"),
        emitter.clone(),
        Origin::ExternalUntrusted,
    );
    rig.bus.emit(event).expect("discovery.found@1 emitted");
}

async fn emit_lost(rig: &Rig, payload: &DiscoveryFoundPayload) {
    let lost = DiscoveryLostPayload {
        fingerprint: payload.fingerprint.clone(),
        transport: payload.transport,
        scope: payload.scope.clone(),
        service_type: payload.service_type.clone(),
        instance_name: payload.instance_name.clone(),
        reason: LostReason::Goodbye,
        matched_adapters: payload.matched_adapters.clone(),
        lost_at: chrono::Utc::now(),
    };
    let event = Event::fact(
        rig.discovery_thing,
        Path::new(DISCOVERY_PREFIX).expect("static path"),
        discovery_lost(),
        serde_json::to_value(&lost).expect("payload json"),
        rig.discovery_principal.clone(),
        Origin::ExternalUntrusted,
    );
    rig.bus.emit(event).expect("discovery.lost@1 emitted");
}

// ---------------------------------------------------------------------------------------------
// Pairing mocks
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct MockHueBridge {
    attempts: Arc<Mutex<usize>>,
    application_key: String,
    client_key: Option<String>,
}

async fn hue_pair_handler(
    State(bridge): State<MockHueBridge>,
    Json(_body): Json<Value>,
) -> Json<Value> {
    let attempt = {
        let mut attempts = bridge.attempts.lock();
        *attempts += 1;
        *attempts
    };
    if attempt == 1 {
        return Json(json!([{
            "error": {
                "type": 101,
                "address": "",
                "description": "link button not pressed"
            }
        }]));
    }
    Json(json!([{
        "success": {
            "username": bridge.application_key,
            "clientkey": bridge.client_key,
        }
    }]))
}

async fn spawn_mock_hue_bridge() -> (std::net::SocketAddr, Arc<Mutex<usize>>) {
    let bridge = MockHueBridge {
        attempts: Arc::new(Mutex::new(0)),
        application_key: HUE_APPLICATION_KEY.to_string(),
        client_key: Some(HUE_CLIENT_KEY.to_string()),
    };
    let attempts = Arc::clone(&bridge.attempts);
    let app = Router::new()
        .route("/api", post(hue_pair_handler))
        .with_state(bridge);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock bridge");
    let address = listener.local_addr().expect("mock bridge address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (address, attempts)
}

#[derive(Debug, Clone, PartialEq)]
struct LutronPairCall {
    host: String,
    server_name: String,
    allowed_cidrs: Vec<String>,
    lap_ca_pem_bytes: usize,
}

struct MockLutronPairer {
    calls: Mutex<Vec<LutronPairCall>>,
    bundle: LutronPairingBundle,
}

impl MockLutronPairer {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            bundle: LutronPairingBundle {
                bridge_ca_pem:
                    b"-----BEGIN CERTIFICATE-----\nMOCK-BRIDGE-CA\n-----END CERTIFICATE-----\n"
                        .to_vec(),
                client_cert_pem:
                    b"-----BEGIN CERTIFICATE-----\nMOCK-CLIENT-CERT\n-----END CERTIFICATE-----\n"
                        .to_vec(),
                client_key_pem:
                    b"-----BEGIN PRIVATE KEY-----\nMOCK-CLIENT-KEY\n-----END PRIVATE KEY-----\n"
                        .to_vec(),
            },
        }
    }

    fn calls(&self) -> Vec<LutronPairCall> {
        self.calls.lock().clone()
    }
}

#[async_trait]
impl LutronPairer for MockLutronPairer {
    async fn pair(
        &self,
        host: String,
        server_name: String,
        lap_ca_pem: Vec<u8>,
        allowed_cidrs: Vec<String>,
        _config: LapPairingConfig,
        _shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<LutronPairingBundle, String> {
        self.calls.lock().push(LutronPairCall {
            host,
            server_name,
            allowed_cidrs,
            lap_ca_pem_bytes: lap_ca_pem.len(),
        });
        Ok(self.bundle.clone())
    }
}

/// A Hue pairer that parks inside the ceremony until the gate fires or the host shuts down.
///
/// Proves that pairing never blocks the request loop and that a shutdown cancels it promptly.
struct GatedHuePairer {
    started: Arc<Notify>,
    finish: Arc<Notify>,
    cancelled: Arc<Notify>,
    cancelled_count: Arc<AtomicUsize>,
}

impl GatedHuePairer {
    fn new() -> Self {
        Self {
            started: Arc::new(Notify::new()),
            finish: Arc::new(Notify::new()),
            cancelled: Arc::new(Notify::new()),
            cancelled_count: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[async_trait]
impl HuePairer for GatedHuePairer {
    async fn pair(
        &self,
        _config: HuePairingConfig,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<HueCredentials, String> {
        self.started.notify_one();
        if *shutdown.borrow() {
            self.cancelled.notify_one();
            return Err("pairing_cancelled".to_string());
        }
        tokio::select! {
            _ = shutdown.changed() => {
                self.cancelled_count.fetch_add(1, Ordering::SeqCst);
                self.cancelled.notify_one();
                Err("pairing_cancelled".to_string())
            }
            _ = self.finish.notified() => Ok(HueCredentials::new(
                HUE_APPLICATION_KEY,
                Some(HUE_CLIENT_KEY.to_string()),
            )),
        }
    }
}

fn vault_entry(
    store: &VaultStore,
    adapter: &str,
    secret: &str,
) -> wrath_adapter_vault::SecretEntry {
    store
        .get(
            &PrincipalId::new(adapter).expect("adapter principal"),
            secret,
        )
        .expect("vault read succeeds")
        .expect("secret is sealed")
}

/// A Hue pairer that ignores the stop signal and reports success once released.
///
/// Models a ceremony that wins the race against a cancel: the credentials it returns must still
/// be dropped without a single vault write.
struct StubbornHuePairer {
    started: Arc<Notify>,
    finish: Arc<Notify>,
}

impl StubbornHuePairer {
    fn new() -> Self {
        Self {
            started: Arc::new(Notify::new()),
            finish: Arc::new(Notify::new()),
        }
    }
}

#[async_trait]
impl HuePairer for StubbornHuePairer {
    async fn pair(
        &self,
        _config: HuePairingConfig,
        _shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<HueCredentials, String> {
        self.started.notify_one();
        self.finish.notified().await;
        Ok(HueCredentials::new(
            HUE_APPLICATION_KEY,
            Some(HUE_CLIENT_KEY.to_string()),
        ))
    }
}

/// Asserts the Hue scope of `instance` holds no secret at all.
fn assert_hue_scope_empty(store: &VaultStore, instance: &str) {
    let hue = PrincipalId::new(HUE_ADAPTER_ID).expect("hue principal");
    for suffix in [HUE_APPLICATION_KEY_SECRET_NAME, HUE_CLIENT_KEY_SECRET_NAME] {
        let name = instance_secret_name(HUE_SECRET_PREFIX, instance, suffix);
        assert!(
            store.get(&hue, &name).expect("vault read").is_none(),
            "{name} must not be sealed"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn discovery_surfaces_every_builtin_candidate_and_forgets_the_lost_one() {
    let rig = boot(None, Arc::new(MockLutronPairer::new())).await;

    let candidates = [
        found_payload(
            "fp-hue",
            "_hue._tcp.local.",
            "Hue Bridge",
            "wrath-adapter-hue",
            "Philips Hue Bridge",
            "192.168.1.20",
            None,
        ),
        found_payload(
            "fp-lutron",
            "_lutron._tcp.local.",
            "Smart Bridge",
            "wrath-adapter-lutron",
            "Lutron Caseta Smart Bridge",
            "192.168.1.21",
            None,
        ),
        found_payload(
            "fp-homekit",
            "_hap._tcp.local.",
            "Lamp",
            "wrath-adapter-homekit-controller",
            "HomeKit Accessory",
            "192.168.1.22",
            Some(51827),
        ),
        found_payload(
            "fp-ha",
            "_home-assistant._tcp.local.",
            "Home",
            "wrath-adapter-ha-bridge",
            "Home Assistant",
            "192.168.1.23",
            Some(8123),
        ),
        found_payload(
            "fp-esphome",
            "_esphomelib._tcp.local.",
            "Sensor",
            "wrath-adapter-esphome",
            "ESPHome Node",
            "192.168.1.24",
            Some(6053),
        ),
        found_payload(
            "fp-matter",
            "_matter-server._tcp.local.",
            "Matter",
            "wrath-adapter-matter",
            "Matter Sidecar",
            "192.168.1.25",
            Some(5580),
        ),
        found_payload(
            "fp-mqtt",
            "_mqtt._tcp.local.",
            "Broker",
            "wrath-adapter-mqtt",
            "MQTT Broker",
            "192.168.1.26",
            Some(1883),
        ),
    ];
    for candidate in &candidates {
        emit_found(&rig, candidate).await;
    }

    let response = wait_for_candidates(&rig, candidates.len()).await;
    assert_eq!(response.available_flows.len(), SetupFlowKind::all().len());
    assert_eq!(response.discovered_candidates.len(), candidates.len());

    let kinds: Vec<SetupFlowKind> = response
        .discovered_candidates
        .iter()
        .map(|candidate| candidate.flow_kind)
        .collect();
    for kind in SetupFlowKind::all() {
        if kind == SetupFlowKind::InsteonPlm {
            // A serial PLM is never announced over mDNS/SSDP; it is configured by path.
            continue;
        }
        assert!(kinds.contains(&kind), "missing candidate kind {kind}");
    }

    let hue = response
        .discovered_candidates
        .iter()
        .find(|candidate| candidate.fingerprint == "fp-hue")
        .expect("hue candidate");
    assert_eq!(
        hue.suggested_endpoint.as_deref(),
        Some("https://192.168.1.20")
    );

    let ha = response
        .discovered_candidates
        .iter()
        .find(|candidate| candidate.fingerprint == "fp-ha")
        .expect("ha candidate");
    assert_eq!(
        ha.suggested_endpoint.as_deref(),
        Some("ws://192.168.1.23:8123/api/websocket")
    );

    emit_lost(&rig, &candidates[0]).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let response = list(&rig).await;
        if response.discovered_candidates.len() == candidates.len() - 1 {
            assert!(!response
                .discovered_candidates
                .iter()
                .any(|candidate| candidate.fingerprint == "fp-hue"));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for the lost candidate to be forgotten"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn hue_flow_pairs_a_loopback_bridge_and_seals_both_keys() {
    let store = Arc::new(VaultStore::in_memory());
    let rig = boot(Some(Arc::clone(&store)), Arc::new(MockLutronPairer::new())).await;
    let (bridge_address, attempts) = spawn_mock_hue_bridge().await;

    let candidate = found_payload(
        "fp-hue-live",
        "_hue._tcp.local.",
        "Hue Bridge",
        "wrath-adapter-hue",
        "Philips Hue Bridge",
        "127.0.0.1",
        Some(bridge_address.port()),
    );
    emit_found(&rig, &candidate).await;
    wait_for_candidates(&rig, 1).await;

    let flow = start_flow(&rig, SetupFlowKind::PhilipsHue, Some("fp-hue-live")).await;
    assert_eq!(flow.step_id, "configure_bridge");
    let base_url_field = flow
        .fields
        .iter()
        .find(|field| field.name == "base_url")
        .expect("base_url field");
    let expected_base_url = format!("https://127.0.0.1:{}", bridge_address.port());
    assert_eq!(
        base_url_field
            .default_value
            .as_ref()
            .and_then(Value::as_str),
        Some(expected_base_url.as_str())
    );

    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({
            "base_url": format!("http://127.0.0.1:{}", bridge_address.port()),
            "timeout_secs": 10,
        }),
    )
    .await;
    assert_eq!(flow.status, SetupFlowStatus::AwaitingInput);
    assert_eq!(flow.step_id, "press_link_button");
    assert!(
        flow.vault_handles.is_empty(),
        "nothing sealed before pairing"
    );

    let flow = submit(&rig, &flow.flow_id, json!({ "confirm_link_button": true })).await;
    assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
    assert!(
        *attempts.lock() >= 2,
        "the real Hue pairer must have polled the mock bridge twice"
    );
    let hue_instance = format!("127-0-0-1-{}", bridge_address.port());
    let application_key_name = instance_secret_name(
        HUE_SECRET_PREFIX,
        &hue_instance,
        HUE_APPLICATION_KEY_SECRET_NAME,
    );
    let client_key_name =
        instance_secret_name(HUE_SECRET_PREFIX, &hue_instance, HUE_CLIENT_KEY_SECRET_NAME);
    assert_eq!(
        flow.vault_handles,
        vec![
            vault_handle(HUE_ADAPTER_ID, &application_key_name),
            vault_handle(HUE_ADAPTER_ID, &client_key_name),
        ]
    );
    assert_eq!(
        flow.config_summary
            .get("owned_prefix")
            .and_then(Value::as_str),
        Some("/hue")
    );
    assert_eq!(
        flow.config_summary
            .get("instance_id")
            .and_then(Value::as_str),
        Some(hue_instance.as_str()),
        "the exact instance slug must be visible to operators"
    );
    assert!(!flow.config_summary.contains_key("token"));

    let application_key = vault_entry(&store, HUE_ADAPTER_ID, &application_key_name);
    assert_eq!(
        application_key.value.as_str().expect("utf-8 secret"),
        HUE_APPLICATION_KEY
    );
    assert_eq!(application_key.metadata.kind, SecretKind::StaticToken);
    let client_key = vault_entry(&store, HUE_ADAPTER_ID, &client_key_name);
    assert_eq!(
        client_key.value.as_str().expect("utf-8 secret"),
        HUE_CLIENT_KEY
    );

    // Neither the snapshot nor any bus event that reached storage may contain a key.
    let snapshot_json = serde_json::to_string(&flow).expect("snapshot json");
    assert!(!snapshot_json.contains(HUE_APPLICATION_KEY));
    assert!(!snapshot_json.contains(HUE_CLIENT_KEY));

    let events = rig.drain_storage();
    let completed = events
        .iter()
        .find(|event| event.schema == schema_flow_completed())
        .expect("setup.flow.completed@1 fact was emitted");
    let completed_json = serde_json::to_string(&completed.payload).expect("completed json");
    assert!(!completed_json.contains(HUE_APPLICATION_KEY));
    assert!(!completed_json.contains(HUE_CLIENT_KEY));
    for event in &events {
        let encoded = serde_json::to_string(&event.payload).expect("event json");
        assert!(!encoded.contains(HUE_APPLICATION_KEY));
        assert!(!encoded.contains(HUE_CLIENT_KEY));
    }
}

#[tokio::test]
async fn home_assistant_mirror_seals_the_token_and_step_inputs_stay_ephemeral() {
    let store = Arc::new(VaultStore::in_memory());
    let rig = boot(Some(Arc::clone(&store)), Arc::new(MockLutronPairer::new())).await;

    let flow = start_flow(&rig, SetupFlowKind::HomeAssistantMirror, None).await;
    assert_eq!(flow.step_id, "configure_connection");
    let read_only = flow
        .fields
        .iter()
        .find(|field| field.name == "read_only")
        .expect("read_only field");
    assert_eq!(read_only.default_value, Some(json!(true)));

    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({
            "ws_url": "ws://127.0.0.1:8123/api/websocket",
            "owned_prefix": "/ha",
            "read_only": true,
        }),
    )
    .await;
    assert_eq!(flow.status, SetupFlowStatus::AwaitingInput);
    assert_eq!(flow.step_id, "seal_token");
    let token_field = flow
        .fields
        .iter()
        .find(|field| field.name == "token")
        .expect("token field");
    assert!(token_field.secret);
    assert!(token_field.default_value.is_none());

    let flow = submit(&rig, &flow.flow_id, json!({ "token": HA_TOKEN })).await;
    assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
    let ha_instance = "127-0-0-1-8123";
    let token_name = instance_secret_name(HA_SECRET_PREFIX, ha_instance, HA_TOKEN_SECRET_NAME);
    assert_eq!(
        flow.vault_handles,
        vec![vault_handle("/adapters/ha-bridge", &token_name)]
    );
    assert_eq!(
        flow.config_summary.get("read_only"),
        Some(&json!(true)),
        "read-only side-by-side mirror must be recorded"
    );
    assert_eq!(
        flow.config_summary.get("ws_url").and_then(Value::as_str),
        Some("ws://127.0.0.1:8123/api/websocket")
    );
    assert_eq!(
        flow.config_summary
            .get("instance_id")
            .and_then(Value::as_str),
        Some(ha_instance)
    );
    assert!(!serde_json::to_string(&flow)
        .expect("snapshot json")
        .contains(HA_TOKEN));

    let sealed = vault_entry(&store, "/adapters/ha-bridge", &token_name);
    assert_eq!(sealed.value.as_str().expect("utf-8 secret"), HA_TOKEN);
    assert_eq!(sealed.metadata.kind, SecretKind::StaticToken);

    // Invariant 11: the ephemeral step request must never reach a Storage subscriber, while
    // the non-secret state responses do.
    assert!(rig.bus.schemas().is_ephemeral(&schema_flow_step()));
    let events = rig.drain_storage();
    assert!(
        events
            .iter()
            .any(|event| event.schema == schema_flow_state()),
        "storage probe must observe non-secret state responses"
    );
    assert!(
        !events
            .iter()
            .any(|event| event.schema == schema_flow_step()),
        "ephemeral step inputs reached a Storage subscriber"
    );
    for event in &events {
        let encoded = serde_json::to_string(&event.payload).expect("event json");
        assert!(!encoded.contains(HA_TOKEN));
    }

    let completed = events
        .iter()
        .find(|event| event.schema == schema_flow_completed())
        .expect("setup.flow.completed@1 fact was emitted");
    let completed_json = serde_json::to_string(&completed.payload).expect("completed json");
    assert!(!completed_json.contains(HA_TOKEN));
    assert!(completed_json.contains(&format!("secret://adapters/ha-bridge/{token_name}")));
}

#[tokio::test]
async fn lutron_flow_seals_ca_cert_and_key_as_radio_keys() {
    let store = Arc::new(VaultStore::in_memory());
    let pairer = Arc::new(MockLutronPairer::new());
    let rig = boot(Some(Arc::clone(&store)), pairer.clone()).await;

    let flow = start_flow(&rig, SetupFlowKind::LutronCaseta, None).await;
    assert_eq!(flow.step_id, "configure_bridge");

    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({
            "host": "192.168.1.40",
            "server_name": "lutron",
            "lap_ca_pem": "-----BEGIN CERTIFICATE-----\nMOCK-INPUT-CA\n-----END CERTIFICATE-----\n",
            "timeout_secs": 30,
        }),
    )
    .await;
    assert_eq!(
        flow.status,
        SetupFlowStatus::AwaitingInput,
        "{:?}",
        flow.error
    );
    assert_eq!(flow.step_id, "press_pairing_button");

    let flow = submit(&rig, &flow.flow_id, json!({ "confirm_button_press": true })).await;
    assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
    let lutron_instance = "192-168-1-40";
    let ca_name =
        instance_secret_name(LUTRON_SECRET_PREFIX, lutron_instance, LUTRON_CA_SECRET_NAME);
    let cert_name = instance_secret_name(
        LUTRON_SECRET_PREFIX,
        lutron_instance,
        LUTRON_CLIENT_CERT_SECRET_NAME,
    );
    let key_name = instance_secret_name(
        LUTRON_SECRET_PREFIX,
        lutron_instance,
        LUTRON_CLIENT_KEY_SECRET_NAME,
    );
    assert_eq!(
        flow.vault_handles,
        vec![
            vault_handle("/adapters/lutron", &ca_name),
            vault_handle("/adapters/lutron", &cert_name),
            vault_handle("/adapters/lutron", &key_name),
        ]
    );
    assert!(
        !flow.config_summary.contains_key("lap_ca_pem"),
        "the bridge CA must live only in the vault, never in config_summary"
    );
    assert!(
        !serde_json::to_string(&flow)
            .expect("snapshot json")
            .contains("MOCK-CLIENT-KEY"),
        "private key must never appear in a snapshot"
    );

    let calls = pairer.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].host, "192.168.1.40");
    assert_eq!(calls[0].server_name, "lutron");
    assert!(calls[0].lap_ca_pem_bytes > 0);
    assert!(!calls[0].allowed_cidrs.is_empty());

    let radio = SecretKind::RadioKey {
        protocol: "lutron_leap".to_string(),
    };
    let bridge_ca = vault_entry(&store, "/adapters/lutron", &ca_name);
    let client_cert = vault_entry(&store, "/adapters/lutron", &cert_name);
    let client_key = vault_entry(&store, "/adapters/lutron", &key_name);
    assert_eq!(bridge_ca.metadata.kind, radio);
    assert_eq!(client_cert.metadata.kind, radio);
    assert_eq!(client_key.metadata.kind, radio);
    assert!(client_key
        .value
        .as_str()
        .expect("utf-8 pem")
        .contains("MOCK-CLIENT-KEY"));
}

#[tokio::test]
async fn homekit_flow_rejects_sample_codes_and_seals_a_valid_one() {
    let store = Arc::new(VaultStore::in_memory());
    let rig = boot(Some(Arc::clone(&store)), Arc::new(MockLutronPairer::new())).await;

    let flow = start_flow(&rig, SetupFlowKind::HomeKitController, None).await;
    assert_eq!(flow.step_id, "configure_accessory");

    // A public target is refused by the controller's local-only egress policy.
    let rejected = submit(
        &rig,
        &flow.flow_id,
        json!({ "target": "203.0.113.9:51827" }),
    )
    .await;
    assert_eq!(rejected.status, SetupFlowStatus::AwaitingInput);
    assert_eq!(rejected.step_id, "configure_accessory");
    assert!(rejected
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("invalid_target"));

    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "target": "127.0.0.1:51827", "accessory_label": "Lamp" }),
    )
    .await;
    assert_eq!(
        flow.status,
        SetupFlowStatus::AwaitingInput,
        "{:?}",
        flow.error
    );
    assert_eq!(flow.step_id, "enter_setup_code");

    for prohibited in ["123-45-678", "031-45-154", "000-00-000"] {
        let rejected = submit(&rig, &flow.flow_id, json!({ "setup_code": prohibited })).await;
        assert_eq!(rejected.step_id, "enter_setup_code");
        assert_eq!(rejected.status, SetupFlowStatus::AwaitingInput);
        assert!(
            rejected
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("setup_code"),
            "{prohibited} should be refused with a setup_code error"
        );
        assert!(rejected.vault_handles.is_empty());
    }

    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "setup_code": HOMEKIT_SETUP_CODE }),
    )
    .await;
    assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
    let code_name = instance_secret_name(
        "homekit",
        "127-0-0-1",
        wrath_adapter_setup::HOMEKIT_SETUP_CODE_SECRET_NAME,
    );
    assert_eq!(
        flow.vault_handles,
        vec![vault_handle("/adapters/homekit-controller", &code_name)]
    );
    assert!(!serde_json::to_string(&flow)
        .expect("snapshot json")
        .contains(HOMEKIT_SETUP_CODE));

    let sealed = vault_entry(&store, "/adapters/homekit-controller", &code_name);
    assert_eq!(
        sealed.value.as_str().expect("utf-8 secret"),
        HOMEKIT_SETUP_CODE
    );
    assert_eq!(
        sealed.metadata.kind,
        SecretKind::RadioKey {
            protocol: "homekit_hap".to_string()
        }
    );
}

#[tokio::test]
async fn insteon_flow_rejects_path_traversal_and_accepts_a_real_device_node() {
    let rig = boot(None, Arc::new(MockLutronPairer::new())).await;

    let flow = start_flow(&rig, SetupFlowKind::InsteonPlm, None).await;
    assert_eq!(flow.step_id, "configure_serial");

    let rejected = submit(
        &rig,
        &flow.flow_id,
        json!({ "serial_port": "/dev/tty../../etc/passwd" }),
    )
    .await;
    assert_eq!(rejected.status, SetupFlowStatus::AwaitingInput);
    assert_eq!(rejected.step_id, "configure_serial");
    assert!(rejected
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("serial_port"));

    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "serial_port": "/dev/ttyUSB0", "owned_prefix": "/insteon" }),
    )
    .await;
    assert_eq!(
        flow.status,
        SetupFlowStatus::AwaitingInput,
        "{:?}",
        flow.error
    );
    assert_eq!(flow.step_id, "confirm_modem");

    let flow = submit(&rig, &flow.flow_id, json!({ "confirm_connected": true })).await;
    assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
    assert!(flow.vault_handles.is_empty());
    assert_eq!(
        flow.config_summary
            .get("serial_port")
            .and_then(Value::as_str),
        Some("/dev/ttyUSB0")
    );
    assert_eq!(
        flow.config_summary
            .get("owned_prefix")
            .and_then(Value::as_str),
        Some("/insteon")
    );
}

#[tokio::test]
async fn secret_steps_fail_closed_without_a_vault() {
    let rig = boot(None, Arc::new(MockLutronPairer::new())).await;

    let flow = start_flow(&rig, SetupFlowKind::HomeAssistantMirror, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "ws_url": "ws://192.168.1.50:8123/api/websocket" }),
    )
    .await;
    let flow = submit(&rig, &flow.flow_id, json!({ "token": HA_TOKEN })).await;

    assert_eq!(flow.status, SetupFlowStatus::Failed);
    assert_eq!(
        flow.error.as_deref(),
        Some(VAULT_UNAVAILABLE),
        "the flow must fail closed with the documented vault error"
    );
    assert!(flow.vault_handles.is_empty());
    assert!(!serde_json::to_string(&flow)
        .expect("snapshot json")
        .contains(HA_TOKEN));

    // The flow is terminal: further step submissions are refused with a typed error payload
    // rather than silently accepted.
    let response = request(
        &rig,
        schema_flow_step(),
        json!({ "flow_id": flow.flow_id, "action": "submit", "inputs": { "token": HA_TOKEN } }),
    )
    .await;
    assert_eq!(response.schema, schema_flow_state());
    let error: SetupFlowErrorPayload =
        serde_json::from_value(response.payload).expect("typed error payload");
    assert_eq!(error.status, SetupFlowStatus::Failed);
    assert!(
        error.error.contains("flow_already_terminal"),
        "error was: {}",
        error.error
    );
    assert!(!serde_json::to_string(&error)
        .expect("error json")
        .contains(HA_TOKEN));
}

#[tokio::test]
async fn all_setup_schemas_are_registered_on_the_bus() {
    let rig = boot(None, Arc::new(MockLutronPairer::new())).await;
    for schema in all_setup_schemas() {
        assert!(
            rig.bus.schemas().get(&schema.name).is_some(),
            "schema {} must be registered",
            schema.name
        );
    }
    assert!(
        rig.bus
            .schemas()
            .get(&schema_flow_step())
            .expect("step schema")
            .ephemeral
    );
    // Candidates are ordinary Facts: `setup.flow.list.response@1` is the authoritative
    // on-demand directory, so a stale advertisement cannot outlive the adapter's pruning.
    assert!(
        !rig.bus
            .schemas()
            .get(&schema_flow_candidate())
            .expect("candidate schema")
            .retained
    );
}

// ---------------------------------------------------------------------------------------------
// Hardening regressions
// ---------------------------------------------------------------------------------------------

const SENTINEL: &str = "SENTINEL_LEAK_TOKEN_999";

#[tokio::test]
async fn malformed_requests_never_echo_the_rejected_payload() {
    let rig = boot(None, Arc::new(MockLutronPairer::new())).await;

    // `inputs` must be an object: a string carrying a secret makes serde fail, and the raw serde
    // error would echo the value back onto the bus.
    let response = request(
        &rig,
        schema_flow_step(),
        json!({ "flow_id": "flow-1", "action": "submit", "inputs": SENTINEL }),
    )
    .await;
    assert_eq!(response.schema, schema_flow_state());
    assert_eq!(
        response.payload.get("error").and_then(Value::as_str),
        Some(INVALID_STEP_REQUEST)
    );
    assert!(!response.payload.to_string().contains(SENTINEL));
    assert!(!serde_json::to_string(&response)
        .expect("event json")
        .contains(SENTINEL));

    let response = request(&rig, schema_flow_start(), json!({ "flow_kind": SENTINEL })).await;
    assert_eq!(response.schema, schema_flow_state());
    assert_eq!(
        response.payload.get("error").and_then(Value::as_str),
        Some(INVALID_START_REQUEST)
    );
    assert!(!response.payload.to_string().contains(SENTINEL));

    let response = request(&rig, schema_flow_list(), json!({ "flow_kind": SENTINEL })).await;
    assert_eq!(response.schema, schema_flow_list_response());
    assert_eq!(
        response.payload.get("error").and_then(Value::as_str),
        Some(INVALID_LIST_REQUEST)
    );
    assert!(!response.payload.to_string().contains(SENTINEL));
    assert!(!serde_json::to_string(&response)
        .expect("event json")
        .contains(SENTINEL));
}

#[tokio::test]
async fn pairing_never_blocks_the_request_loop_and_shutdown_cancels_it() {
    let pairer = Arc::new(GatedHuePairer::new());
    let store = Arc::new(VaultStore::in_memory());
    let config = SetupAdapterConfig::default().with_hue_pairer(pairer.clone());
    let rig = boot_with(config, Some(store), Arc::new(MockLutronPairer::new())).await;

    let flow = start_flow(&rig, SetupFlowKind::PhilipsHue, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "base_url": "http://127.0.0.1:59999", "allow_insecure_http": true }),
    )
    .await;
    assert_eq!(flow.step_id, "press_link_button");

    // Drive the pairing step without awaiting its (parked) response.
    let event = setup_request(
        &rig,
        &root(),
        schema_flow_step(),
        json!({ "flow_id": flow.flow_id, "action": "submit", "inputs": { "confirm_link_button": true } }),
        30_000,
    );
    let bus = Arc::clone(&rig.bus);
    let pending = tokio::spawn(async move { bus.request(event).await });

    tokio::time::timeout(Duration::from_secs(5), pairer.started.notified())
        .await
        .expect("the pairing ceremony must start");

    // While the ceremony is parked, an unrelated request answers immediately.
    let listed = tokio::time::timeout(Duration::from_secs(2), list(&rig))
        .await
        .expect("setup.flow.list@1 must not be blocked by an in-flight pairing");
    let active = listed
        .active_flows
        .iter()
        .find(|snapshot| snapshot.flow_id == flow.flow_id)
        .expect("the pairing flow is listed");
    assert_eq!(active.status, SetupFlowStatus::Pairing);

    // A concurrent step on the same flow is refused as busy, not queued.
    let busy = tokio::time::timeout(
        Duration::from_secs(2),
        request(
            &rig,
            schema_flow_step(),
            json!({ "flow_id": flow.flow_id, "action": "submit", "inputs": {} }),
        ),
    )
    .await
    .expect("a concurrent step must answer immediately");
    let error: SetupFlowErrorPayload =
        serde_json::from_value(busy.payload).expect("typed error payload");
    assert!(
        error.error.contains("flow_busy"),
        "error was: {}",
        error.error
    );

    // Shutdown cancels the parked ceremony promptly.
    let started_at = tokio::time::Instant::now();
    assert!(rig.stop_setup());
    tokio::time::timeout(Duration::from_secs(2), pairer.cancelled.notified())
        .await
        .expect("shutdown must cancel the pairing ceremony");
    assert!(started_at.elapsed() < Duration::from_secs(2));
    assert_eq!(pairer.cancelled_count.load(Ordering::SeqCst), 1);

    pending.abort();
}

#[tokio::test]
async fn cancelling_while_pairing_stops_the_ceremony_and_seals_nothing() {
    let pairer = Arc::new(GatedHuePairer::new());
    let store = Arc::new(VaultStore::in_memory());
    let config = SetupAdapterConfig::default().with_hue_pairer(pairer.clone());
    let rig = boot_with(
        config,
        Some(Arc::clone(&store)),
        Arc::new(MockLutronPairer::new()),
    )
    .await;

    let flow = start_flow(&rig, SetupFlowKind::PhilipsHue, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "base_url": "http://127.0.0.1:59999", "allow_insecure_http": true }),
    )
    .await;
    assert_eq!(flow.step_id, "press_link_button");

    // Drive the pairing step without awaiting its (parked) response.
    let event = setup_request(
        &rig,
        &root(),
        schema_flow_step(),
        json!({ "flow_id": flow.flow_id, "action": "submit", "inputs": { "confirm_link_button": true } }),
        30_000,
    );
    let bus = Arc::clone(&rig.bus);
    let pending = tokio::spawn(async move { bus.request(event).await });

    tokio::time::timeout(Duration::from_secs(5), pairer.started.notified())
        .await
        .expect("the pairing ceremony must start");

    // A cancel answers immediately, while the ceremony is still parked.
    let cancelled = tokio::time::timeout(
        Duration::from_secs(2),
        request(
            &rig,
            schema_flow_step(),
            json!({ "flow_id": flow.flow_id, "action": "cancel", "inputs": {} }),
        ),
    )
    .await
    .expect("a cancel must never wait for the ceremony");
    let snapshot: SetupFlowSnapshot =
        serde_json::from_value(cancelled.payload).expect("cancel snapshot");
    assert_eq!(snapshot.status, SetupFlowStatus::Cancelled);

    // The flow's stop signal reaches the pairer, freeing its pairing-pool slot.
    tokio::time::timeout(Duration::from_secs(2), pairer.cancelled.notified())
        .await
        .expect("cancelling the flow must interrupt the parked ceremony");
    assert_eq!(pairer.cancelled_count.load(Ordering::SeqCst), 1);

    // Release the gate too: even a racing success must not seal anything.
    pairer.finish.notify_waiters();
    let response = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .expect("the pairing request must answer after the cancel")
        .expect("pairing task joins")
        .expect("pairing request round-trips");
    let final_snapshot: SetupFlowSnapshot =
        serde_json::from_value(response.payload).expect("final snapshot");
    assert_eq!(final_snapshot.status, SetupFlowStatus::Cancelled);
    assert!(final_snapshot.vault_handles.is_empty());

    // Zero keys sealed and no completion fact emitted.
    assert_hue_scope_empty(&store, "127-0-0-1-59999");
    let events = rig.drain_storage();
    assert!(
        !events
            .iter()
            .any(|event| event.schema == schema_flow_completed()),
        "a cancelled pairing must never emit setup.flow.completed@1"
    );
}

#[tokio::test]
async fn credentials_returned_after_a_cancel_are_dropped_without_becoming_vault_entries() {
    let pairer = Arc::new(StubbornHuePairer::new());
    let store = Arc::new(VaultStore::in_memory());
    let config = SetupAdapterConfig::default().with_hue_pairer(pairer.clone());
    let rig = boot_with(
        config,
        Some(Arc::clone(&store)),
        Arc::new(MockLutronPairer::new()),
    )
    .await;

    let flow = start_flow(&rig, SetupFlowKind::PhilipsHue, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "base_url": "http://127.0.0.1:59998", "allow_insecure_http": true }),
    )
    .await;

    let event = setup_request(
        &rig,
        &root(),
        schema_flow_step(),
        json!({ "flow_id": flow.flow_id, "action": "submit", "inputs": { "confirm_link_button": true } }),
        30_000,
    );
    let bus = Arc::clone(&rig.bus);
    let pending = tokio::spawn(async move { bus.request(event).await });
    tokio::time::timeout(Duration::from_secs(5), pairer.started.notified())
        .await
        .expect("the pairing ceremony must start");

    let snapshot: SetupFlowSnapshot = serde_json::from_value(
        request(
            &rig,
            schema_flow_step(),
            json!({ "flow_id": flow.flow_id, "action": "cancel", "inputs": {} }),
        )
        .await
        .payload,
    )
    .expect("cancel snapshot");
    assert_eq!(snapshot.status, SetupFlowStatus::Cancelled);

    // The ignored ceremony now reports the keys it issued; they must be dropped unsealed.
    pairer.finish.notify_one();
    let response = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .expect("the pairing task must finish")
        .expect("pairing task joins")
        .expect("pairing request round-trips");
    let final_snapshot: SetupFlowSnapshot =
        serde_json::from_value(response.payload).expect("final snapshot");
    assert_eq!(final_snapshot.status, SetupFlowStatus::Cancelled);
    assert!(final_snapshot.vault_handles.is_empty());

    assert_hue_scope_empty(&store, "127-0-0-1-59998");
    let events = rig.drain_storage();
    assert!(!events
        .iter()
        .any(|event| event.schema == schema_flow_completed()));
}

#[tokio::test]
async fn a_principal_cannot_list_step_or_cancel_another_principals_flow() {
    let rig = boot(None, Arc::new(MockLutronPairer::new())).await;
    let alice = PrincipalId::new("/users/alice").expect("principal");
    let bob = PrincipalId::new("/users/bob").expect("principal");
    authorize(&rig.bus, &alice);
    authorize(&rig.bus, &bob);

    let response = request_as(
        &rig,
        &alice,
        schema_flow_start(),
        json!({ "flow_kind": "insteon_plm" }),
    )
    .await;
    let flow: SetupFlowSnapshot = serde_json::from_value(response.payload).expect("start snapshot");

    // Bob cannot even see it.
    let response = request_as(&rig, &bob, schema_flow_list(), json!({})).await;
    let bobs: SetupFlowListResponse =
        serde_json::from_value(response.payload).expect("list response");
    assert!(
        bobs.active_flows.is_empty(),
        "a principal must not list another principal's flows"
    );

    // Bob cannot step or cancel it.
    for action in ["submit", "cancel"] {
        let response = request_as(
            &rig,
            &bob,
            schema_flow_step(),
            json!({ "flow_id": flow.flow_id, "action": action, "inputs": { "serial_port": "/dev/ttyUSB0" } }),
        )
        .await;
        let error: SetupFlowErrorPayload =
            serde_json::from_value(response.payload).expect("typed error payload");
        assert!(
            error.error.contains("forbidden"),
            "{action} error was: {}",
            error.error
        );
    }

    // Alice still owns it, and can cancel it.
    let response = request_as(
        &rig,
        &alice,
        schema_flow_step(),
        json!({ "flow_id": flow.flow_id, "action": "cancel", "inputs": {} }),
    )
    .await;
    let snapshot: SetupFlowSnapshot =
        serde_json::from_value(response.payload).expect("cancel snapshot");
    assert_eq!(snapshot.status, SetupFlowStatus::Cancelled);

    // ...but a cancelled flow is terminal.
    let response = request_as(
        &rig,
        &alice,
        schema_flow_step(),
        json!({ "flow_id": flow.flow_id, "action": "cancel", "inputs": {} }),
    )
    .await;
    let error: SetupFlowErrorPayload =
        serde_json::from_value(response.payload).expect("typed error payload");
    assert!(error.error.contains("flow_already_terminal"));
}

#[tokio::test]
async fn two_esphome_nodes_seal_distinct_secrets_and_reuse_fails_closed() {
    let store = Arc::new(VaultStore::in_memory());
    let rig = boot(Some(Arc::clone(&store)), Arc::new(MockLutronPairer::new())).await;

    let mut handles = Vec::new();
    for host in ["192.168.1.24", "192.168.1.25"] {
        let flow = start_flow(&rig, SetupFlowKind::EsphomeNode, None).await;
        let flow = submit(&rig, &flow.flow_id, json!({ "host": host, "port": 6053 })).await;
        let flow = submit(&rig, &flow.flow_id, json!({ "encryption_key": NOISE_PSK })).await;
        assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
        assert_eq!(flow.vault_handles.len(), 1);
        handles.push((host.to_string(), flow.vault_handles[0].clone()));
    }

    assert_ne!(
        handles[0].1, handles[1].1,
        "two nodes must never share a vault handle"
    );
    for (host, handle) in &handles {
        let instance = host.replace('.', "-") + "-6053";
        let name = instance_secret_name(
            ESPHOME_SECRET_PREFIX,
            &instance,
            ESPHOME_ENCRYPTION_KEY_SECRET_NAME,
        );
        assert_eq!(handle, &vault_handle("/adapters/esphome", &name));
        assert_eq!(
            vault_entry(&store, "/adapters/esphome", &name)
                .value
                .as_str()
                .expect("utf-8 secret"),
            NOISE_PSK
        );
    }

    // Reusing an existing instance without the explicit opt-in fails closed.
    let flow = start_flow(&rig, SetupFlowKind::EsphomeNode, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "host": "192.168.1.24", "port": 6053 }),
    )
    .await;
    let flow = submit(&rig, &flow.flow_id, json!({ "encryption_key": NOISE_PSK })).await;
    assert_eq!(flow.status, SetupFlowStatus::Failed);
    assert_eq!(flow.error.as_deref(), Some(SECRET_ALREADY_EXISTS));
    assert!(flow.vault_handles.is_empty());

    // With `replace_existing: true` the overwrite is allowed.
    let flow = start_flow(&rig, SetupFlowKind::EsphomeNode, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "host": "192.168.1.24", "port": 6053 }),
    )
    .await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "encryption_key": NOISE_PSK, "replace_existing": true }),
    )
    .await;
    assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
}

#[tokio::test]
async fn a_pre_sealed_handle_is_accepted_without_sending_the_value() {
    let store = Arc::new(VaultStore::in_memory());
    let rig = boot(Some(Arc::clone(&store)), Arc::new(MockLutronPairer::new())).await;

    let handle = "secret://adapters/ha-bridge/ha.127-0-0-1-8123.access_token";
    let principal = PrincipalId::new("/adapters/ha-bridge").expect("principal");
    store
        .put(SecretEntry::new(
            principal.clone(),
            "ha.127-0-0-1-8123.access_token",
            vec!["127.0.0.1".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(HA_TOKEN),
            None,
        ))
        .expect("pre-sealed secret");

    let flow = start_flow(&rig, SetupFlowKind::HomeAssistantMirror, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "ws_url": "ws://127.0.0.1:8123/api/websocket" }),
    )
    .await;
    let flow = submit(&rig, &flow.flow_id, json!({ "token_handle": handle })).await;
    assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
    assert_eq!(flow.vault_handles, vec![handle.to_string()]);
    assert!(!serde_json::to_string(&flow)
        .expect("snapshot json")
        .contains(HA_TOKEN));

    // A valid key for the first endpoint cannot be substituted at another endpoint.
    let other = start_flow(&rig, SetupFlowKind::HomeAssistantMirror, None).await;
    let other = submit(
        &rig,
        &other.flow_id,
        json!({ "ws_url": "ws://127.0.0.1:8124/api/websocket" }),
    )
    .await;
    let other = submit(&rig, &other.flow_id, json!({ "token_handle": handle })).await;
    assert_eq!(other.status, SetupFlowStatus::AwaitingInput);
    assert_eq!(other.error.as_deref(), Some(INVALID_SECRET_HANDLE));
    assert!(other.vault_handles.is_empty());

    // An unknown handle is a single, uniform, retryable answer: the flow survives and the
    // caller learns nothing about which vault scopes exist.
    let flow = start_flow(&rig, SetupFlowKind::HomeAssistantMirror, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "ws_url": "ws://127.0.0.1:8123/api/websocket" }),
    )
    .await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "token_handle": "secret://adapters/ha-bridge/missing" }),
    )
    .await;
    assert_eq!(flow.status, SetupFlowStatus::AwaitingInput);
    assert_eq!(flow.step_id, "seal_token");
    assert_eq!(flow.error.as_deref(), Some(INVALID_SECRET_HANDLE));
    assert!(flow.vault_handles.is_empty());

    // A handle scoped to another adapter is refused the same way, without touching the flow.
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "token_handle": "secret://adapters/hue/hue.bridge.application_key" }),
    )
    .await;
    assert_eq!(flow.status, SetupFlowStatus::AwaitingInput);
    assert_eq!(flow.error.as_deref(), Some(INVALID_SECRET_HANDLE));
    assert!(flow.vault_handles.is_empty());
}

#[tokio::test]
async fn mqtt_username_is_omitted_from_the_completed_fact() {
    let store = Arc::new(VaultStore::in_memory());
    let rig = boot(Some(Arc::clone(&store)), Arc::new(MockLutronPairer::new())).await;

    let flow = start_flow(&rig, SetupFlowKind::MqttBroker, None).await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "host": "192.168.1.60", "port": 1883 }),
    )
    .await;
    let flow = submit(
        &rig,
        &flow.flow_id,
        json!({ "username": "broker-user", "password": "broker-password-123" }),
    )
    .await;
    assert_eq!(flow.status, SetupFlowStatus::Completed, "{:?}", flow.error);
    assert_eq!(
        flow.config_summary.get("username").and_then(Value::as_str),
        Some("broker-user")
    );
    let instance = "192-168-1-60-1883";
    let password_name =
        instance_secret_name(MQTT_SECRET_PREFIX, instance, MQTT_PASSWORD_SECRET_NAME);
    assert_eq!(
        flow.vault_handles,
        vec![vault_handle("/adapters/mqtt", &password_name)]
    );

    let events = rig.drain_storage();
    let completed = events
        .iter()
        .find(|event| event.schema == schema_flow_completed())
        .expect("setup.flow.completed@1 fact was emitted");
    let payload = completed.payload.to_string();
    assert!(!payload.contains("broker-password-123"));
    assert!(
        !payload.contains("broker-user"),
        "the completed fact must not carry the MQTT username"
    );
    assert!(payload.contains(&password_name));
}

#[tokio::test]
async fn discovery_is_scoped_and_trusted() {
    let rig = boot(None, Arc::new(MockLutronPairer::new())).await;
    let candidate = found_payload(
        "fp-trusted",
        "_hue._tcp.local.",
        "Hue Bridge",
        "wrath-adapter-hue",
        "Philips Hue Bridge",
        "192.168.1.30",
        None,
    );

    // A non-discovery principal cannot seed the candidate cache.
    emit_found_from(&rig, &root(), &candidate).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(list(&rig).await.discovered_candidates.is_empty());

    // ...nor can the discovery principal at a path outside its namespace.
    let other = Path::new("/other").expect("static path");
    rig.bus
        .paths()
        .register(other.clone(), vec![discovery_found()], Vec::new())
        .expect("other thing registers");
    emit_found_at(&rig, other, &candidate).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(list(&rig).await.discovered_candidates.is_empty());

    // The trusted discovery principal inside its namespace is accepted.
    emit_found(&rig, &candidate).await;
    let response = wait_for_candidates(&rig, 1).await;
    assert!(response.discovered_candidates[0].unverified);
}
