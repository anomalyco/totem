//! Live end-to-end tests: a real `totem_adapter_homekit::HomeKitBridgeAdapter`
//! (HAP-IP accessory) driven by this crate's HAP-IP Controller Adapter over a real
//! loopback TCP socket, including SRP-6a pairing, encrypted sessions, `EVENT/1.0`
//! pushes and `PUT /characteristics` control.
//!
//! All addresses are RFC 5737 / loopback test values; nothing machine-specific is
//! written anywhere.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};

use totem_adapter_homekit::crypto::CryptoError;
use totem_adapter_homekit::mdns::InMemoryAdvertiser;
use totem_adapter_homekit::store::InMemoryPairingStore;
use totem_adapter_homekit::{HomeKitBridgeAdapter, HomeKitBridgeConfig, PairingStore};
use totem_adapter_homekit_controller::{
    local_only_policy, lock, lock_schema, ControllerError, ControllerIdentity,
    ControllerPairingStore, HapClient, HomeKitControllerAdapter, HomeKitControllerConfig,
    InMemoryControllerStore,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::{
    AdapterApp, HandlerResponse, RequestContext, SdkError, SdkResult, TestHarness,
};
use totem_core::{
    BusAction, EventKind, Path, PrincipalId, PrincipalKind, Schema, SchemaName, SchemaPattern,
    SubscriberClass,
};

const SYNC_TIMEOUT: Duration = Duration::from_secs(20);
const FACT_TIMEOUT: Duration = Duration::from_secs(5);

const DEMO_PRINCIPAL: &str = "/adapters/demo-homekit-things";
const CONTROLLER_PRINCIPAL: &str = "/adapters/totem-adapter-homekit-controller";

#[derive(Debug, Default)]
struct DemoState {
    lamp_on: bool,
    lamp_level: u64,
    locked: bool,
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

fn request_schema_descriptor(raw: &str) -> Schema {
    Schema::new(schema_name(raw), json!({ "type": "object" }))
        .with_description("Demo adapter request schema for HomeKit controller tests")
}

/// Boots a demo Totem Adapter exposing `/rooms/living/lamp`, `/rooms/living/temp`
/// and `/rooms/front/lock` on the *bridge* bus.
fn build_demo_adapter(state: Arc<Mutex<DemoState>>) -> SdkResult<AdapterApp> {
    build_demo_adapter_with(state, false)
}

/// As [`build_demo_adapter`], but `silent_lock` models an accessory that accepts a
/// `lock@1` Request without acting on it: the handler answers with a Response
/// carrying its *unchanged* `LockCurrentState` and emits no Fact.
///
/// The Controller must therefore not invent an optimistic `lock@1` Fact of its own.
fn build_demo_adapter_with(
    state: Arc<Mutex<DemoState>>,
    silent_lock: bool,
) -> SdkResult<AdapterApp> {
    let switch_request = schema_name("switch.request@1");
    let brightness_request = schema_name("brightness.request@1");
    let lock_request = schema_name("lock.request@1");

    let switch_state = Arc::clone(&state);
    let switch_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&switch_state);
        async move {
            let on = payload
                .get("on")
                .and_then(Value::as_bool)
                .ok_or_else(|| SdkError::handler("invalid_payload", "missing boolean 'on'"))?;
            state.lock().lamp_on = on;
            let fact = json!({ "on": on });
            request.emit_fact_caused_by(schemas::switch(), fact.clone())?;
            Ok(HandlerResponse::json(fact))
        }
    };

    let brightness_state = Arc::clone(&state);
    let brightness_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&brightness_state);
        async move {
            let level = payload
                .get("level")
                .and_then(Value::as_u64)
                .ok_or_else(|| SdkError::handler("invalid_payload", "missing integer 'level'"))?;
            state.lock().lamp_level = level.min(100);
            let fact = json!({ "level": level.min(100) });
            request.emit_fact_caused_by(schemas::brightness(), fact.clone())?;
            Ok(HandlerResponse::json(fact))
        }
    };

    let lock_state = Arc::clone(&state);
    let lock_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&lock_state);
        async move {
            let locked = payload
                .get("locked")
                .and_then(Value::as_bool)
                .or_else(|| {
                    payload
                        .get("target_state")
                        .and_then(Value::as_u64)
                        .map(|state| state == 1)
                })
                .ok_or_else(|| SdkError::handler("invalid_payload", "missing 'locked' state"))?;
            let fact = if silent_lock {
                // The accessory accepted the write but has not acted yet: report its
                // unchanged `LockCurrentState` and emit nothing at all.
                let current = state.lock().locked;
                json!({ "locked": current, "state": if current { 1 } else { 0 } })
            } else {
                state.lock().locked = locked;
                json!({ "locked": locked, "state": if locked { 1 } else { 0 } })
            };
            if !silent_lock {
                request.emit_fact_caused_by(lock(), fact.clone())?;
            }
            Ok(HandlerResponse::json(fact))
        }
    };

    let app = AdapterApp::builder("demo-homekit-things", "/rooms")?
        .register_schemas(vec![
            schemas::switch_schema(),
            schemas::brightness_schema(),
            schemas::temperature_schema(),
            lock_schema(),
            request_schema_descriptor("switch.request@1"),
            request_schema_descriptor("brightness.request@1"),
            request_schema_descriptor("lock.request@1"),
        ])
        .mount_thing(
            "/rooms/living/lamp",
            vec![schemas::switch(), schemas::brightness()],
            vec![switch_request.clone(), brightness_request.clone()],
        )?
        .mount_thing("/rooms/living/temp", vec![schemas::temperature()], vec![])?
        .mount_thing(
            "/rooms/front/lock",
            vec![lock()],
            vec![lock_request.clone()],
        )?
        .on_request::<Value, _, _>("/rooms/living/lamp", switch_request, switch_handler)?
        .on_request::<Value, _, _>("/rooms/living/lamp", brightness_request, brightness_handler)?
        .on_request::<Value, _, _>("/rooms/front/lock", lock_request, lock_handler)?
        .build()?;
    Ok(app)
}

/// Boots a real HAP-IP bridge on `127.0.0.1:0` and returns its bound address.
async fn boot_bridge(harness: &TestHarness, setup_code: &str) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("read bound address");
    let store = Arc::new(
        InMemoryPairingStore::new("AA:BB:CC:DD:EE:FF", setup_code).expect("pairing store"),
    );
    let bridge = HomeKitBridgeAdapter::with_listener(
        listener,
        HomeKitBridgeConfig::default(),
        store,
        Arc::new(InMemoryAdvertiser::new()),
    )
    .expect("build HomeKit bridge");
    harness
        .mount_adapter(Arc::new(bridge))
        .await
        .expect("mount HomeKit bridge");
    addr
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).expect("static principal id is valid")
}

fn controller_store(controller_id: &str) -> Arc<dyn ControllerPairingStore> {
    Arc::new(InMemoryControllerStore::new(controller_id).expect("controller store"))
}

/// Pins `action` on a *Critical* schema to the Thing's immutable `ThingId`.
///
/// `lock@1` and `cover@1` are `SafetyClass::Critical`, so a non-pinned path-glob
/// Grant on a newly mounted Thing downgrades to `Ask` — and `Emit`/`Receive` can
/// never suspend. Totem deployments therefore pin Critical capabilities; these
/// tests do exactly the same thing a deployment does.
fn pin_critical(
    harness: &TestHarness,
    who: &PrincipalId,
    action: BusAction,
    path: &str,
    schema: SchemaName,
) {
    harness
        .pin_path(who, action, path, SchemaPattern::Exact(schema))
        .expect("pin Critical-schema grant to the ThingId");
}

fn assert_thing_mounted(harness: &TestHarness, path: &str) {
    let parsed = Path::new(path).expect("valid Totem path");
    assert!(
        harness.bus().paths().resolve(&parsed).is_some(),
        "expected controller Thing '{path}' to be mounted"
    );
}

#[tokio::test]
async fn live_pair_discover_events_and_control_against_totem_homekit_bridge() {
    const SETUP_CODE: &str = "111-22-333";

    // --- Bridge bus: demo adapter + real HAP-IP bridge ---
    let bridge_harness = Arc::new(TestHarness::new());
    let demo_state = Arc::new(Mutex::new(DemoState::default()));
    let demo = build_demo_adapter(Arc::clone(&demo_state)).expect("demo adapter");
    bridge_harness
        .mount_app(Arc::new(demo))
        .await
        .expect("mount demo adapter");
    let bridge_addr = boot_bridge(&bridge_harness, SETUP_CODE).await;

    // Seed the demo Things with known state. `lock@1` is Critical, so the root
    // emitter, the demo adapter and the bridge's own observer all need pinned
    // grants on the lock Thing.
    let root = PrincipalId::root();
    pin_critical(
        &bridge_harness,
        &root,
        BusAction::Emit,
        "/rooms/front/lock",
        lock(),
    );
    pin_critical(
        &bridge_harness,
        &principal(DEMO_PRINCIPAL),
        BusAction::Emit,
        "/rooms/front/lock",
        lock(),
    );
    pin_critical(
        &bridge_harness,
        &principal("/adapters/homekit"),
        BusAction::Receive,
        "/rooms/front/lock",
        lock(),
    );
    bridge_harness
        .emit(
            "/rooms/living/lamp",
            schemas::switch(),
            json!({ "on": false }),
        )
        .expect("seed lamp switch");
    bridge_harness
        .emit(
            "/rooms/living/lamp",
            schemas::brightness(),
            json!({ "level": 0 }),
        )
        .expect("seed lamp brightness");
    bridge_harness
        .emit(
            "/rooms/living/temp",
            schemas::temperature(),
            json!({ "celsius": 21.0 }),
        )
        .expect("seed temperature");
    bridge_harness
        .emit(
            "/rooms/front/lock",
            lock(),
            json!({ "locked": true, "state": 1 }),
        )
        .expect("seed lock");
    demo_state.lock().locked = true;

    // --- Controller bus: HAP-IP controller paired with the live bridge ---
    let controller_harness = TestHarness::new();
    let config = HomeKitControllerConfig::new(bridge_addr)
        .with_setup_code(SETUP_CODE)
        .with_accessory_label("totem-test-bridge");
    let controller =
        HomeKitControllerAdapter::build(config, controller_store("totem-controller-e2e"))
            .expect("controller adapter");
    controller_harness
        .mount_app(controller.app())
        .await
        .expect("mount controller adapter");
    tokio::time::timeout(SYNC_TIMEOUT, controller.wait_synced())
        .await
        .expect("controller sync timed out")
        .expect("controller sync failed");

    // Pair-Setup + Pair-Verify + encrypted GET /accessories projected real Things.
    assert_thing_mounted(&controller_harness, "/homekit/lamp");
    assert_thing_mounted(&controller_harness, "/homekit/temp");
    assert_thing_mounted(&controller_harness, "/homekit/lock");

    let temperature_fact = controller_harness
        .next_fact_matching("/homekit/temp", schemas::temperature(), FACT_TIMEOUT)
        .await
        .expect("initial temperature@1 Fact");
    assert_eq!(temperature_fact.payload["celsius"], json!(21.0));

    let switch_fact = controller_harness
        .next_fact_matching("/homekit/lamp", schemas::switch(), FACT_TIMEOUT)
        .await
        .expect("initial switch@1 Fact");
    assert_eq!(switch_fact.payload["on"], json!(false));

    // Critical lock state: pin the Controller's own Emit/Receive grants, then
    // verify an encrypted EVENT/1.0 push becomes a normalized lock@1 Fact.
    let controller_principal = principal(CONTROLLER_PRINCIPAL);
    pin_critical(
        &controller_harness,
        &controller_principal,
        BusAction::Emit,
        "/homekit/lock",
        lock(),
    );
    pin_critical(
        &controller_harness,
        &controller_principal,
        BusAction::Receive,
        "/homekit/lock",
        lock(),
    );
    // The test's passive observer is root, so it needs the same pinned Receive.
    pin_critical(
        &controller_harness,
        &root,
        BusAction::Receive,
        "/homekit/lock",
        lock(),
    );
    bridge_harness
        .emit(
            "/rooms/front/lock",
            lock(),
            json!({ "locked": false, "state": 0 }),
        )
        .expect("emit unlocked state");
    let lock_fact = controller_harness
        .next_fact_matching("/homekit/lock", lock(), FACT_TIMEOUT)
        .await
        .expect("EVENT/1.0 lock push");
    assert_eq!(lock_fact.payload["locked"], json!(false));
    assert_eq!(lock_fact.payload["state"], json!(0));

    // --- Encrypted EVENT/1.0 push: temperature and lamp switch ---
    bridge_harness
        .emit(
            "/rooms/living/temp",
            schemas::temperature(),
            json!({ "celsius": 23.5 }),
        )
        .expect("emit new temperature");
    let pushed_temperature = controller_harness
        .next_fact_matching("/homekit/temp", schemas::temperature(), FACT_TIMEOUT)
        .await
        .expect("EVENT/1.0 temperature push");
    assert_eq!(pushed_temperature.payload["celsius"], json!(23.5));

    bridge_harness
        .emit(
            "/rooms/living/lamp",
            schemas::switch(),
            json!({ "on": true }),
        )
        .expect("emit lamp switch state");
    let pushed_switch = controller_harness
        .next_fact_matching("/homekit/lamp", schemas::switch(), FACT_TIMEOUT)
        .await
        .expect("EVENT/1.0 switch push");
    assert_eq!(pushed_switch.payload["on"], json!(true));

    // --- Encrypted PUT /characteristics: switch + brightness control ---
    let switch_response = controller_harness
        .request("/homekit/lamp", schemas::switch(), json!({ "on": true }))
        .await
        .expect("switch request");
    assert!(matches!(switch_response.kind, EventKind::Response { .. }));
    assert_eq!(switch_response.payload["on"], json!(true));
    assert!(demo_state.lock().lamp_on, "bridge demo lamp must be ON");

    let brightness_response = controller_harness
        .request(
            "/homekit/lamp",
            schemas::brightness(),
            json!({ "level": 0.75 }),
        )
        .await
        .expect("brightness request");
    assert!(matches!(
        brightness_response.kind,
        EventKind::Response { .. }
    ));
    assert_eq!(brightness_response.payload["level"], json!(0.75));
    assert_eq!(
        demo_state.lock().lamp_level,
        75,
        "bridge demo lamp brightness must be 75 of 0..=100"
    );
}

#[tokio::test]
async fn reconnect_pair_verify_with_persisted_ltpk_without_setup_code() {
    const SETUP_CODE: &str = "222-33-444";

    let bridge_harness = Arc::new(TestHarness::new());
    let demo =
        build_demo_adapter(Arc::new(Mutex::new(DemoState::default()))).expect("demo adapter");
    bridge_harness
        .mount_app(Arc::new(demo))
        .await
        .expect("mount demo adapter");
    let bridge_addr = boot_bridge(&bridge_harness, SETUP_CODE).await;

    let store: Arc<InMemoryControllerStore> =
        Arc::new(InMemoryControllerStore::new("totem-controller-reconnect").expect("store"));

    // First controller: Pair-Setup with the setup code. The bus must exist before
    // the adapter is built so its schema Grants predate no mount (Totem ordering).
    let first_harness = TestHarness::new();
    let first = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(bridge_addr).with_setup_code(SETUP_CODE),
        Arc::clone(&store) as Arc<dyn ControllerPairingStore>,
    )
    .expect("first controller adapter");
    first_harness
        .mount_app(first.app())
        .await
        .expect("mount first controller");
    tokio::time::timeout(SYNC_TIMEOUT, first.wait_synced())
        .await
        .expect("first controller sync timed out")
        .expect("first controller sync failed");
    assert!(store.is_paired(), "pairing must be persisted in the store");

    // Second controller: no setup code, same persisted store -> Pair-Verify only.
    let second_harness = TestHarness::new();
    let second = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(bridge_addr).with_accessory_label("reconnect"),
        Arc::clone(&store) as Arc<dyn ControllerPairingStore>,
    )
    .expect("second controller adapter");
    second_harness
        .mount_app(second.app())
        .await
        .expect("mount second controller");
    tokio::time::timeout(SYNC_TIMEOUT, second.wait_synced())
        .await
        .expect("reconnect Pair-Verify timed out")
        .expect("reconnect Pair-Verify failed");

    assert_thing_mounted(&second_harness, "/homekit/temp");
    assert_thing_mounted(&second_harness, "/homekit/lamp");
}

#[tokio::test]
async fn rejects_wrong_ltpk_mitm_during_pair_verify() {
    const SETUP_CODE: &str = "333-44-555";

    let bridge_harness = Arc::new(TestHarness::new());
    let demo =
        build_demo_adapter(Arc::new(Mutex::new(DemoState::default()))).expect("demo adapter");
    bridge_harness
        .mount_app(Arc::new(demo))
        .await
        .expect("mount demo adapter");
    let bridge_addr = boot_bridge(&bridge_harness, SETUP_CODE).await;

    let store = InMemoryControllerStore::new("totem-controller-mitm").expect("store");
    let identity = store.identity();

    let client = HapClient::connect(bridge_addr, local_only_policy(), Arc::clone(&identity))
        .await
        .expect("connect");
    let paired = client
        .pair_setup(SETUP_CODE, "test-bridge", &store)
        .await
        .expect("pair setup");
    client
        .pair_verify(&paired.accessory_id, &paired.ltpk)
        .await
        .expect("pair verify with the real LTPK");

    let mut tampered_ltpk = paired.ltpk;
    tampered_ltpk[0] ^= 0xFF;

    let attacker = HapClient::connect(bridge_addr, local_only_policy(), Arc::clone(&identity))
        .await
        .expect("connect attacker session");
    let error = match attacker
        .pair_verify(&paired.accessory_id, &tampered_ltpk)
        .await
    {
        Ok(()) => panic!("tampered AccessoryLTPK must never verify"),
        Err(error) => error,
    };
    assert!(
        matches!(
            error,
            ControllerError::Crypto(CryptoError::SignatureInvalid)
        ),
        "expected an Ed25519 signature failure, got {error}"
    );
}

#[tokio::test]
async fn rejects_non_local_and_cloud_metadata_ssrf_targets() {
    let identity =
        Arc::new(ControllerIdentity::generate("totem-controller-ssrf").expect("identity"));

    let metadata: SocketAddr = "169.254.169.254:80".parse().expect("static address");
    let public: SocketAddr = "203.0.113.10:80".parse().expect("static address");

    for target in [metadata, public] {
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            HapClient::connect(target, local_only_policy(), Arc::clone(&identity)),
        )
        .await
        .expect("egress must be rejected before any TCP connect");

        let error = match outcome {
            Ok(_) => panic!("target {target} must be blocked by the egress policy"),
            Err(error) => error,
        };
        assert!(
            matches!(error, ControllerError::EgressDenied(_)),
            "expected EgressDenied for {target}, got {error}"
        );
    }
}

#[tokio::test]
async fn critical_lock_schema_enforces_ask_approval() {
    const SETUP_CODE: &str = "444-55-666";

    let bridge_harness = Arc::new(TestHarness::new());
    let demo_state = Arc::new(Mutex::new(DemoState::default()));
    let demo = build_demo_adapter(Arc::clone(&demo_state)).expect("demo adapter");
    bridge_harness
        .mount_app(Arc::new(demo))
        .await
        .expect("mount demo adapter");
    let bridge_addr = boot_bridge(&bridge_harness, SETUP_CODE).await;

    let root = PrincipalId::root();
    pin_critical(
        &bridge_harness,
        &root,
        BusAction::Emit,
        "/rooms/front/lock",
        lock(),
    );
    pin_critical(
        &bridge_harness,
        &principal(DEMO_PRINCIPAL),
        BusAction::Emit,
        "/rooms/front/lock",
        lock(),
    );
    pin_critical(
        &bridge_harness,
        &principal("/adapters/homekit"),
        BusAction::Receive,
        "/rooms/front/lock",
        lock(),
    );
    bridge_harness
        .emit(
            "/rooms/front/lock",
            lock(),
            json!({ "locked": false, "state": 0 }),
        )
        .expect("seed unlocked lock");

    let controller_harness = TestHarness::new();
    let guest = controller_harness
        .register_principal(
            "/principals/guest",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .expect("register guest principal");
    controller_harness
        .allow(
            &guest,
            BusAction::Request,
            "/homekit/**",
            SchemaPattern::Exact(lock()),
        )
        .expect("grant path-glob Request on /homekit/**");

    let controller = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(bridge_addr).with_setup_code(SETUP_CODE),
        controller_store("totem-controller-critical"),
    )
    .expect("controller adapter");
    controller_harness
        .mount_app(controller.app())
        .await
        .expect("mount controller adapter");
    tokio::time::timeout(SYNC_TIMEOUT, controller.wait_synced())
        .await
        .expect("controller sync timed out")
        .expect("controller sync failed");

    // The Controller must be able to receive the approved Request and emit its
    // Critical Fact/Response: pin its own Emit/Receive grants to the lock ThingId.
    let controller_principal = principal(CONTROLLER_PRINCIPAL);
    pin_critical(
        &controller_harness,
        &controller_principal,
        BusAction::Emit,
        "/homekit/lock",
        lock(),
    );
    pin_critical(
        &controller_harness,
        &controller_principal,
        BusAction::Receive,
        "/homekit/lock",
        lock(),
    );
    // The approving requester also needs a pinned Receive grant to get the
    // Critical Response back (path-glob Receive cannot suspend for Ask either).
    pin_critical(
        &controller_harness,
        &guest,
        BusAction::Receive,
        "/homekit/lock",
        lock(),
    );

    // `lock@1` is SafetyClass::Critical, so a path-glob grant on a newly mounted
    // Thing downgrades to Ask until explicitly approved.
    let pending = controller_harness
        .assert_ask_required(&guest, "/homekit/lock", lock(), json!({ "locked": true }))
        .await;
    assert_eq!(pending.ask().schema, lock());
    assert_eq!(pending.ask().principal, guest);

    let response = pending.approve().await.expect("approve lock request");
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "expected a correlated Response, got {:?}",
        response.kind
    );
    assert_eq!(response.payload["locked"], json!(true));
    assert!(
        demo_state.lock().locked,
        "the bridge demo lock must be locked after approval"
    );
}

/// H1 regression: a Critical `lock@1` Request must answer with a correlated Response
/// and must **not** publish an optimistic retained `lock@1` Fact before the
/// accessory reports `LockCurrentState` over `EVENT/1.0`.
#[tokio::test]
async fn lock_request_returns_response_without_optimistic_retained_fact() {
    const SETUP_CODE: &str = "556-67-778";

    let bridge_harness = Arc::new(TestHarness::new());
    let demo_state = Arc::new(Mutex::new(DemoState {
        locked: true,
        ..Default::default()
    }));
    // The accessory accepts the write but never pushes `LockCurrentState`, so any
    // `lock@1` Fact on the controller bus here would be a fabricated one.
    let demo = build_demo_adapter_with(Arc::clone(&demo_state), true).expect("demo adapter");
    bridge_harness
        .mount_app(Arc::new(demo))
        .await
        .expect("mount demo adapter");
    let bridge_addr = boot_bridge(&bridge_harness, SETUP_CODE).await;

    let root = PrincipalId::root();
    pin_critical(
        &bridge_harness,
        &root,
        BusAction::Emit,
        "/rooms/front/lock",
        lock(),
    );
    pin_critical(
        &bridge_harness,
        &principal(DEMO_PRINCIPAL),
        BusAction::Emit,
        "/rooms/front/lock",
        lock(),
    );
    pin_critical(
        &bridge_harness,
        &principal("/adapters/homekit"),
        BusAction::Receive,
        "/rooms/front/lock",
        lock(),
    );
    bridge_harness
        .emit(
            "/rooms/front/lock",
            lock(),
            json!({ "locked": true, "state": 1 }),
        )
        .expect("seed locked state");

    let controller_harness = TestHarness::new();
    let guest = controller_harness
        .register_principal(
            "/principals/guest",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .expect("register guest principal");
    controller_harness
        .allow(
            &guest,
            BusAction::Request,
            "/homekit/**",
            SchemaPattern::Exact(lock()),
        )
        .expect("grant path-glob Request on /homekit/**");

    let controller = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(bridge_addr).with_setup_code(SETUP_CODE),
        controller_store("totem-controller-no-optimistic-lock"),
    )
    .expect("controller adapter");
    controller_harness
        .mount_app(controller.app())
        .await
        .expect("mount controller adapter");
    tokio::time::timeout(SYNC_TIMEOUT, controller.wait_synced())
        .await
        .expect("controller sync timed out")
        .expect("controller sync failed");

    let controller_principal = principal(CONTROLLER_PRINCIPAL);
    pin_critical(
        &controller_harness,
        &controller_principal,
        BusAction::Emit,
        "/homekit/lock",
        lock(),
    );
    pin_critical(
        &controller_harness,
        &controller_principal,
        BusAction::Receive,
        "/homekit/lock",
        lock(),
    );
    pin_critical(
        &controller_harness,
        &guest,
        BusAction::Receive,
        "/homekit/lock",
        lock(),
    );

    // Discard any retained Fact produced while mounting (the Critical Emit grant is
    // only pinned now, so usually none exists), then start from a clean slate.
    assert_thing_mounted(&controller_harness, "/homekit/lock");
    let _ = controller_harness
        .next_fact_matching("/homekit/lock", lock(), Duration::from_millis(250))
        .await;
    controller_harness.drain_events();

    let pending = controller_harness
        .assert_ask_required(&guest, "/homekit/lock", lock(), json!({ "locked": false }))
        .await;
    let response = pending.approve().await.expect("approve lock request");
    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "expected a correlated Response, got {:?}",
        response.kind
    );
    assert_eq!(response.payload["locked"], json!(false));
    assert!(
        demo_state.lock().locked,
        "the silent accessory must not have acted on the write (still locked)"
    );

    let optimistic = controller_harness
        .next_fact_matching("/homekit/lock", lock(), Duration::from_millis(750))
        .await;
    assert!(
        matches!(optimistic, Err(SdkError::Timeout(_))),
        "a lock@1 Request must not optimistically emit a retained Fact before the \
         accessory confirms via LockCurrentState, got {optimistic:?}"
    );
}

/// Counting loopback proxy: forwards bytes to `target` and records how many TCP
/// connections the controller opened.
struct CountingProxy {
    addr: SocketAddr,
    attempts: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
}

async fn counting_proxy(target: SocketAddr) -> CountingProxy {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy listener");
    let addr = listener.local_addr().expect("proxy address");
    let attempts = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));

    let counter = Arc::clone(&attempts);
    let in_flight = Arc::clone(&active);
    tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            in_flight.fetch_add(1, Ordering::SeqCst);
            let in_flight = Arc::clone(&in_flight);
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
                in_flight.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });

    CountingProxy {
        addr,
        attempts,
        active,
    }
}

/// H3 regression: a terminal Pair-Setup error (wrong setup code -> Authentication)
/// must stop the retry loop after a single attempt instead of burning through HAP's
/// 100-try lockout.
#[tokio::test]
async fn wrong_setup_code_fails_pairing_once_without_retrying() {
    const BRIDGE_CODE: &str = "556-67-778";
    const WRONG_CODE: &str = "111-22-333";

    let bridge_harness = Arc::new(TestHarness::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let bridge_addr = listener.local_addr().expect("read bound address");
    let store = Arc::new(
        InMemoryPairingStore::new("AA:BB:CC:DD:EE:FF", BRIDGE_CODE).expect("pairing store"),
    );
    let bridge = Arc::new(
        HomeKitBridgeAdapter::with_listener(
            listener,
            HomeKitBridgeConfig::default(),
            Arc::clone(&store) as Arc<dyn totem_adapter_homekit::PairingStore>,
            Arc::new(InMemoryAdvertiser::new()),
        )
        .expect("build HomeKit bridge"),
    );
    bridge_harness
        .mount_adapter(bridge)
        .await
        .expect("mount HomeKit bridge");

    let proxy = counting_proxy(bridge_addr).await;

    let controller_harness = TestHarness::new();
    let controller = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(proxy.addr)
            .with_setup_code(WRONG_CODE)
            // Aggressive reconnect backoff: if the controller retried the terminal
            // error it would open many connections inside the observation window.
            .with_reconnect_backoff(Duration::from_millis(25), Duration::from_millis(50)),
        controller_store("totem-controller-wrong-setup-code"),
    )
    .expect("controller adapter");
    controller_harness
        .mount_app(controller.app())
        .await
        .expect("mount controller adapter");

    // Wait until the first Pair-Setup attempt has completed and its connection closed.
    // SRP-3072 modular exponentiation is slow in debug builds, so allow the same
    // generous budget the other pairing E2E tests use.
    let mut completed = false;
    for _ in 0..2_000 {
        if proxy.attempts.load(Ordering::SeqCst) >= 1 && proxy.active.load(Ordering::SeqCst) == 0 {
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        completed,
        "the controller never completed its first Pair-Setup attempt"
    );

    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let attempts = proxy.attempts.load(Ordering::SeqCst);
    assert_eq!(
        attempts, 1,
        "a terminal Pair-Setup error must stop pairing retries, but the controller \
         opened {attempts} connections"
    );
    assert!(
        !store.is_paired(),
        "a wrong setup code must never result in a stored pairing"
    );
}
