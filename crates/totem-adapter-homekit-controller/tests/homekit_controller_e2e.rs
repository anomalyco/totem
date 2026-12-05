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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use totem_adapter_homekit::crypto::CryptoError;
use totem_adapter_homekit::mdns::InMemoryAdvertiser;
use totem_adapter_homekit::store::InMemoryPairingStore;
use totem_adapter_homekit::{
    hap_uuid, CharacteristicRule, HapFormat, HomeKitBridgeAdapter, HomeKitBridgeConfig,
    PairingStore, ProjectionRegistry, SchemaProjectionRule,
};
use totem_adapter_homekit_controller::{
    battery, battery_schema, blind, blind_schema, color, color_schema, fan, fan_schema,
    local_only_policy, lock, lock_schema, motion, motion_schema, normalize_hap_uuid, outlet,
    outlet_schema, ControllerError, ControllerIdentity, ControllerPairingStore, HapClient,
    HomeKitControllerAdapter, HomeKitControllerConfig, InMemoryControllerStore, PairedAccessory,
    Projection, ProjectionError, MAX_ACCESSORIES, MAX_CHARACTERISTICS_PER_SERVICE,
    MAX_COLOR_TEMPERATURE_MIREDS, MAX_SERVICES_PER_ACCESSORY, MIN_COLOR_TEMPERATURE_MIREDS,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::{
    AdapterApp, HandlerResponse, RequestContext, SdkError, SdkResult, TestHarness,
};
use totem_core::{
    BusAction, EventKind, Path, PathGlob, PrincipalId, PrincipalKind, SafetyClass, Schema,
    SchemaName, SchemaPattern, SubscriberClass,
};

const SYNC_TIMEOUT: Duration = Duration::from_secs(20);
const FACT_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound for one Totem `Request` round trip issued by these tests.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound for one forced re-verify (`HomeKitControllerAdapter::reverify`).
const REVERIFY_TIMEOUT: Duration = Duration::from_secs(20);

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

/// Every mounted path matching `glob`, sorted, for assertions that must not depend on
/// the exact HAP instance identifiers the bridge allocated.
fn mounted_paths(harness: &TestHarness, glob: &str) -> Vec<String> {
    let parsed = PathGlob::new(glob).expect("valid Totem path glob");
    let mut paths: Vec<String> = harness
        .bus()
        .paths()
        .match_glob(&parsed)
        .into_iter()
        .map(|(path, _)| path.as_str().to_string())
        .collect();
    paths.sort();
    paths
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
    // Apple Home's bridge may only command a protected device through a grant pinned to it.
    pin_critical(
        &bridge_harness,
        &principal("/adapters/homekit"),
        BusAction::Request,
        "/rooms/front/lock",
        SchemaName::parse("lock.request@1").expect("static schema"),
    );
    // Invariant 1 (owner-fact rule): the demo adapter owns these Things, so the seeded
    // accessory state is emitted by the adapter itself rather than by root.
    for state_schema in [schemas::switch(), schemas::brightness(), schemas::temperature()] {
        bridge_harness
            .allow(
                &principal(DEMO_PRINCIPAL),
                BusAction::Emit,
                "/rooms/**",
                SchemaPattern::Exact(state_schema),
            )
            .expect("the demo adapter's Emit grant on its own state schemas installs");
    }
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
            "/rooms/living/lamp",
            schemas::switch(),
            json!({ "on": false }),
        )
        .expect("seed lamp switch");
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
            "/rooms/living/lamp",
            schemas::brightness(),
            json!({ "level": 0 }),
        )
        .expect("seed lamp brightness");
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
            "/rooms/living/temp",
            schemas::temperature(),
            json!({ "celsius": 21.0 }),
        )
        .expect("seed temperature");
    // `lock@1` is Critical, so the bridge derives HAP `LockCurrentState` ONLY from an
    // explicit `current_state` field: `locked` and `state` are the request-shaped
    // spellings an owner echoes when it *accepts* a write, and reading them here would
    // report a bolt as moved before it has. An owner Fact must therefore carry
    // `current_state` to move the bridge's confirmed lock state at all.
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
            "/rooms/front/lock",
            lock(),
            json!({ "locked": true, "state": 1, "current_state": 1 }),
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
        .emit_as(
            &principal(DEMO_PRINCIPAL),
            "/rooms/front/lock",
            lock(),
            json!({ "locked": false, "state": 0, "current_state": 0 }),
        )
        .expect("emit unlocked state");
    // The controller owns the lock, so it already reported the state it read while syncing;
    // the pushed change is the next one that says unlocked.
    let lock_fact = loop {
        let fact = controller_harness
            .next_fact_matching("/homekit/lock", lock(), FACT_TIMEOUT)
            .await
            .expect("EVENT/1.0 lock push");
        if fact.payload["locked"] == json!(false) {
            break fact;
        }
    };
    assert_eq!(lock_fact.payload["locked"], json!(false));
    assert_eq!(lock_fact.payload["state"], json!(0));

    // --- Encrypted EVENT/1.0 push: temperature and lamp switch ---
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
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
        .emit_as(
            &principal(DEMO_PRINCIPAL),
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
    // Apple Home's bridge may only command a protected device through a grant pinned to it.
    pin_critical(
        &bridge_harness,
        &principal("/adapters/homekit"),
        BusAction::Request,
        "/rooms/front/lock",
        SchemaName::parse("lock.request@1").expect("static schema"),
    );
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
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
    // Apple Home's bridge may only command a protected device through a grant pinned to it.
    pin_critical(
        &bridge_harness,
        &principal("/adapters/homekit"),
        BusAction::Request,
        "/rooms/front/lock",
        SchemaName::parse("lock.request@1").expect("static schema"),
    );
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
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

// ---------------------------------------------------------------------------
// Full-service projection, control round trips, forced re-verify, bridge restart
// and hostile accessory databases.
//
// Everything below runs against a REAL `totem-adapter-homekit` bridge mounted under
// `totem_core::Supervisor` (through `TestHarness`, which starts every adapter with
// `Supervisor::start_root_adapter`) and a REAL encrypted HAP-IP session.
// ---------------------------------------------------------------------------

/// Custom state schema driving the *legacy* HAP Fan service UUID `40`.
///
/// `40` is the legacy `Fan` service; HAP R2 Section 8.9 assigns `41` to
/// `GarageDoorOpener`. A bridge rule deliberately advertises `40` carrying
/// `CurrentDoorState` / `TargetDoorState` so the Controller must refuse to project
/// it as a Critical `cover@1` Thing.
fn legacy_fan_state() -> SchemaName {
    schema_name("legacy_fan@1")
}

fn legacy_fan_request() -> SchemaName {
    schema_name("legacy_fan.request@1")
}

/// Request schema a `6B` characteristic would produce if it were ever written.
fn odd_request() -> SchemaName {
    schema_name("odd.request@1")
}

/// State schema driving the hostile oversized HAP service.
fn hostile_state() -> SchemaName {
    schema_name("hostile@1")
}

/// Mutable state of the full demo "accessory" on the bridge bus.
///
/// Every field records what the bridge decoded from a HAP `PUT /characteristics`
/// write, so a test can assert the accessory received the right HAP values.
#[derive(Debug, Default)]
struct FullDemoState {
    switch_on: bool,
    brightness: u64,
    hue: f64,
    saturation: f64,
    color_temp_mireds: u64,
    color_temp_kelvin: u64,
    fan_on: bool,
    fan_speed: f64,
    outlet_on: bool,
    outlet_in_use: bool,
    blind_target: Option<u64>,
    /// Number of times a `6B` characteristic was written (must stay `0`).
    odd_writes: usize,
    /// Number of times the legacy `40` service was written (must stay `0`).
    legacy_fan_writes: usize,
}

fn state_descriptor(raw: &str) -> Schema {
    Schema::new(schema_name(raw), json!({ "type": "object" }))
        .with_description("Demo adapter state schema for HomeKit controller tests")
}

/// Boots a demo Totem Adapter exposing one Thing per HAP service the Controller now
/// projects: garage door, motion + occupancy, colour lightbulb, fan, outlet, battery,
/// window covering and the deliberately hostile legacy `40` service.
fn build_full_demo_adapter(state: Arc<Mutex<FullDemoState>>) -> SdkResult<AdapterApp> {
    let switch_request = schema_name("switch.request@1");
    let brightness_request = schema_name("brightness.request@1");
    let color_request = schema_name("color.request@1");
    let color_temp_request = schema_name("color_temp.request@1");
    let cover_request = schema_name("cover.request@1");
    let fan_request = schema_name("fan.request@1");
    let outlet_request = schema_name("outlet.request@1");
    let blind_request = schema_name("blind.request@1");
    let odd_request_schema = odd_request();
    let legacy_fan_request_schema = legacy_fan_request();
    let legacy_fan_state_schema = legacy_fan_state();

    let switch_state = Arc::clone(&state);
    let switch_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&switch_state);
        async move {
            let on = payload
                .get("on")
                .and_then(Value::as_bool)
                .ok_or_else(|| SdkError::handler("invalid_payload", "missing boolean 'on'"))?;
            state.lock().switch_on = on;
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
            let clamped = level.min(100);
            state.lock().brightness = clamped;
            let fact = json!({ "level": clamped });
            request.emit_fact_caused_by(schemas::brightness(), fact.clone())?;
            Ok(HandlerResponse::json(fact))
        }
    };

    let color_state = Arc::clone(&state);
    let color_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&color_state);
        async move {
            let fact = {
                let mut guard = state.lock();
                if let Some(hue) = payload.get("hue").and_then(Value::as_f64) {
                    guard.hue = hue;
                }
                if let Some(saturation) = payload.get("saturation").and_then(Value::as_f64) {
                    guard.saturation = saturation;
                }
                json!({ "hue": guard.hue, "saturation": guard.saturation })
            };
            request.emit_fact_caused_by(color(), fact.clone())?;
            Ok(HandlerResponse::json(fact))
        }
    };

    let color_temp_state = Arc::clone(&state);
    let color_temp_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&color_temp_state);
        async move {
            let mireds = payload
                .get("mireds")
                .and_then(Value::as_u64)
                .ok_or_else(|| SdkError::handler("invalid_payload", "missing integer 'mireds'"))?;
            let kelvin = payload.get("kelvin").and_then(Value::as_u64).unwrap_or(0);
            {
                let mut guard = state.lock();
                guard.color_temp_mireds = mireds;
                guard.color_temp_kelvin = kelvin;
            }
            let fact = json!({ "mireds": mireds, "kelvin": kelvin });
            request.emit_fact_caused_by(schemas::color_temp(), fact.clone())?;
            Ok(HandlerResponse::json(fact))
        }
    };

    let fan_state = Arc::clone(&state);
    let fan_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&fan_state);
        async move {
            let fact = {
                let mut guard = state.lock();
                if let Some(on) = payload.get("on").and_then(Value::as_bool) {
                    guard.fan_on = on;
                }
                if let Some(speed) = payload.get("speed").and_then(Value::as_f64) {
                    guard.fan_speed = speed;
                }
                json!({ "on": guard.fan_on, "speed": guard.fan_speed })
            };
            request.emit_fact_caused_by(fan(), fact.clone())?;
            Ok(HandlerResponse::json(fact))
        }
    };

    let outlet_state = Arc::clone(&state);
    let outlet_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&outlet_state);
        async move {
            let on = payload
                .get("on")
                .and_then(Value::as_bool)
                .ok_or_else(|| SdkError::handler("invalid_payload", "missing boolean 'on'"))?;
            {
                let mut guard = state.lock();
                guard.outlet_on = on;
                guard.outlet_in_use = on;
            }
            let fact = json!({ "on": on, "in_use": on });
            request.emit_fact_caused_by(outlet(), fact.clone())?;
            Ok(HandlerResponse::json(fact))
        }
    };

    let blind_state = Arc::clone(&state);
    let blind_handler = move |request: RequestContext, payload: Value| {
        let state = Arc::clone(&blind_state);
        async move {
            // The shared `blind@1` counts 0.0 fully closed to 1.0 fully open.
            let target = payload
                .get("target_position")
                .and_then(Value::as_f64)
                .filter(|target| (0.0..=1.0).contains(target))
                .ok_or_else(|| {
                    SdkError::handler("invalid_payload", "missing 'target_position' fraction")
                })?;
            state.lock().blind_target = Some((target * 100.0).round() as u64);
            let fact = json!({
                "position": target,
                "target_position": target,
                "state": "stopped"
            });
            request.emit_fact_caused_by(blind(), fact.clone())?;
            Ok(HandlerResponse::json(fact))
        }
    };

    let odd_state = Arc::clone(&state);
    let odd_handler = move |_request: RequestContext, _payload: Value| {
        let state = Arc::clone(&odd_state);
        async move {
            state.lock().odd_writes += 1;
            Ok(HandlerResponse::json(json!({ "odd": true })))
        }
    };

    let legacy_state = Arc::clone(&state);
    let legacy_handler = move |_request: RequestContext, payload: Value| {
        let state = Arc::clone(&legacy_state);
        async move {
            state.lock().legacy_fan_writes += 1;
            Ok(HandlerResponse::json(json!({ "target_state": payload })))
        }
    };

    let app = AdapterApp::builder("demo-homekit-things", "/rooms")?
        .register_schemas(vec![
            schemas::switch_schema(),
            schemas::brightness_schema(),
            schemas::color_temp_schema(),
            schemas::occupancy_schema(),
            schemas::cover_schema(),
            color_schema(),
            fan_schema(),
            outlet_schema(),
            battery_schema(),
            blind_schema(),
            motion_schema(),
            state_descriptor("legacy_fan@1"),
            request_schema_descriptor("switch.request@1"),
            request_schema_descriptor("brightness.request@1"),
            request_schema_descriptor("color.request@1"),
            request_schema_descriptor("color_temp.request@1"),
            request_schema_descriptor("cover.request@1"),
            request_schema_descriptor("fan.request@1"),
            request_schema_descriptor("outlet.request@1"),
            request_schema_descriptor("blind.request@1"),
            request_schema_descriptor("odd.request@1"),
            request_schema_descriptor("legacy_fan.request@1"),
        ])
        .mount_thing(
            "/rooms/garage/door",
            vec![schemas::cover()],
            vec![cover_request],
        )?
        .mount_thing(
            "/rooms/hall/presence",
            vec![motion(), schemas::occupancy()],
            vec![],
        )?
        .mount_thing(
            "/rooms/kitchen/lamp",
            vec![
                schemas::switch(),
                schemas::brightness(),
                color(),
                schemas::color_temp(),
            ],
            vec![
                switch_request.clone(),
                brightness_request.clone(),
                color_request.clone(),
                color_temp_request.clone(),
            ],
        )?
        .mount_thing("/rooms/bedroom/fan", vec![fan()], vec![fan_request.clone()])?
        .mount_thing(
            "/rooms/kitchen/outlet",
            vec![outlet()],
            vec![outlet_request.clone()],
        )?
        .mount_thing("/rooms/entry/sensor", vec![battery()], vec![])?
        .mount_thing(
            "/rooms/patio/blind",
            vec![blind()],
            vec![blind_request.clone(), odd_request_schema],
        )?
        .mount_thing(
            "/rooms/garage/legacy-fan",
            vec![legacy_fan_state_schema],
            vec![legacy_fan_request_schema.clone()],
        )?
        .on_request::<Value, _, _>("/rooms/kitchen/lamp", switch_request, switch_handler)?
        .on_request::<Value, _, _>(
            "/rooms/kitchen/lamp",
            brightness_request,
            brightness_handler,
        )?
        .on_request::<Value, _, _>("/rooms/kitchen/lamp", color_request, color_handler)?
        .on_request::<Value, _, _>(
            "/rooms/kitchen/lamp",
            color_temp_request,
            color_temp_handler,
        )?
        .on_request::<Value, _, _>("/rooms/bedroom/fan", fan_request, fan_handler)?
        .on_request::<Value, _, _>("/rooms/kitchen/outlet", outlet_request, outlet_handler)?
        .on_request::<Value, _, _>("/rooms/patio/blind", blind_request, blind_handler)?
        .on_request::<Value, _, _>("/rooms/patio/blind", odd_request(), odd_handler)?
        .on_request::<Value, _, _>(
            "/rooms/garage/legacy-fan",
            legacy_fan_request_schema,
            legacy_handler,
        )?
        .build()?;
    Ok(app)
}

/// Demo adapter exposing one Thing whose HAP service carries more characteristics
/// than [`MAX_CHARACTERISTICS_PER_SERVICE`].
fn build_hostile_demo_adapter() -> SdkResult<AdapterApp> {
    let schema = hostile_state();
    let app = AdapterApp::builder("demo-homekit-things", "/rooms")?
        .register_schemas(vec![state_descriptor("hostile@1")])
        .mount_thing("/rooms/attic/hostile", vec![schema], vec![])?
        .build()?;
    Ok(app)
}

fn perms(entries: &[&str]) -> Vec<String> {
    entries.iter().map(|entry| (*entry).to_string()).collect()
}

/// Bridge projection registry: the built-ins plus two deliberately hostile rules.
///
/// * `legacy_fan_uuid_40` advertises HAP service `40` (the legacy `Fan` UUID) while
///   carrying garage-door characteristics, so a Controller that confused `40` with
///   `GarageDoorOpener` (`41`) would project a Critical `cover@1` Thing.
/// * `window_covering_bogus_6b` adds characteristic `6B` to the real `8C`
///   `WindowCovering` service. `6B` is **not** HAP `TargetPosition` (`7C`).
fn full_registry() -> ProjectionRegistry {
    let mut registry = ProjectionRegistry::with_builtins();

    let legacy_state = legacy_fan_state();
    registry.register_rule(SchemaProjectionRule {
        name: "legacy_fan_uuid_40".to_string(),
        service_type: "40".to_string(),
        required_schemas: vec![legacy_state.clone()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![
            CharacteristicRule {
                hap_type: hap_uuid::CURRENT_DOOR_STATE.to_string(),
                format: HapFormat::Uint8,
                perms: perms(&["pr", "ev"]),
                unit: None,
                min_value: Some(0.0),
                max_value: Some(4.0),
                min_step: Some(1.0),
                default_value: json!(1),
                state_schema: legacy_state.clone(),
                request_schema: None,
                extract_state: Arc::new(|value: &Value| -> Option<Value> {
                    value.get("state").cloned()
                }),
                encode_write: None,
            },
            CharacteristicRule {
                hap_type: hap_uuid::TARGET_DOOR_STATE.to_string(),
                format: HapFormat::Uint8,
                perms: perms(&["pr", "pw", "ev"]),
                unit: None,
                min_value: Some(0.0),
                max_value: Some(1.0),
                min_step: Some(1.0),
                default_value: json!(1),
                state_schema: legacy_state,
                request_schema: Some(legacy_fan_request()),
                extract_state: Arc::new(|value: &Value| -> Option<Value> {
                    value.get("target_state").cloned()
                }),
                encode_write: Some(Arc::new(|value: &Value| -> Option<Value> {
                    Some(json!({ "target_state": value.clone() }))
                })),
            },
        ],
    });

    registry.register_rule(SchemaProjectionRule {
        name: "window_covering_bogus_6b".to_string(),
        service_type: hap_uuid::WINDOW_COVERING.to_string(),
        required_schemas: vec![blind()],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics: vec![CharacteristicRule {
            hap_type: "6B".to_string(),
            format: HapFormat::Uint8,
            perms: perms(&["pr", "pw", "ev"]),
            unit: None,
            min_value: Some(0.0),
            max_value: Some(100.0),
            min_step: Some(1.0),
            default_value: json!(0),
            state_schema: blind(),
            request_schema: Some(odd_request()),
            extract_state: Arc::new(|value: &Value| -> Option<Value> {
                value.get("target_position").cloned()
            }),
            encode_write: Some(Arc::new(|value: &Value| -> Option<Value> {
                Some(json!({ "odd": value.clone() }))
            })),
        }],
    });

    registry
}

/// Bridge projection registry advertising one service with more characteristics than
/// [`MAX_CHARACTERISTICS_PER_SERVICE`].
fn hostile_registry() -> ProjectionRegistry {
    let mut registry = ProjectionRegistry::with_builtins();
    let schema = hostile_state();
    let characteristics: Vec<CharacteristicRule> = (0..=MAX_CHARACTERISTICS_PER_SERVICE as u64)
        .map(|index| CharacteristicRule {
            // `0x1000..` is valid short HAP hex and collides with no Apple-defined type.
            hap_type: format!("{:X}", 0x1000 + index),
            format: HapFormat::Uint8,
            perms: perms(&["pr", "ev"]),
            unit: None,
            min_value: Some(0.0),
            max_value: Some(255.0),
            min_step: Some(1.0),
            default_value: json!(0),
            state_schema: schema.clone(),
            request_schema: None,
            extract_state: Arc::new(|_value: &Value| -> Option<Value> { None }),
            encode_write: None,
        })
        .collect();
    registry.register_rule(SchemaProjectionRule {
        name: "hostile_oversized_service".to_string(),
        service_type: "B8".to_string(),
        required_schemas: vec![schema],
        any_of_schemas: Vec::new(),
        excluded_if_present: Vec::new(),
        safety: SafetyClass::Standard,
        characteristics,
    });
    registry
}

async fn bind_ephemeral_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener")
}

/// Binds `127.0.0.1:port` with a bounded retry, so a restarted bridge can take the
/// port a just-stopped bridge released.
async fn bind_with_retry(port: u16) -> TcpListener {
    let addr: SocketAddr = format!("127.0.0.1:{port}")
        .parse()
        .expect("loopback socket address");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match TcpListener::bind(addr).await {
            Ok(listener) => return listener,
            Err(error) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the restarted bridge could not bind {addr}: {error}"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Boots a real HAP-IP bridge on `listener` under the harness' `totem_core::Supervisor`.
async fn boot_bridge_with(
    harness: &TestHarness,
    listener: TcpListener,
    store: Arc<InMemoryPairingStore>,
    registry: ProjectionRegistry,
) -> SocketAddr {
    let addr = listener.local_addr().expect("read bound address");
    let bridge = HomeKitBridgeAdapter::with_listener(
        listener,
        HomeKitBridgeConfig::default(),
        store as Arc<dyn PairingStore>,
        Arc::new(InMemoryAdvertiser::new()),
    )
    .expect("build HomeKit bridge")
    .with_projection_registry(registry);
    harness
        .mount_adapter(Arc::new(bridge))
        .await
        .expect("mount HomeKit bridge");
    addr
}

/// Pins the `SafetyClass::Critical` `cover@1` grants a bridge bus needs.
fn pin_cover_grants(harness: &TestHarness, path: &str) {
    pin_critical(
        harness,
        &PrincipalId::root(),
        BusAction::Emit,
        path,
        schemas::cover(),
    );
    pin_critical(
        harness,
        &principal(DEMO_PRINCIPAL),
        BusAction::Emit,
        path,
        schemas::cover(),
    );
    pin_critical(
        harness,
        &principal("/adapters/homekit"),
        BusAction::Receive,
        path,
        schemas::cover(),
    );
    // Apple Home's bridge may only command a protected device through a grant pinned to it.
    pin_critical(
        harness,
        &principal("/adapters/homekit"),
        BusAction::Request,
        path,
        schemas::cover(),
    );
}

/// Pins the Controller's own Critical `cover@1` Emit/Receive plus the observer's Receive.
fn pin_controller_cover(harness: &TestHarness, path: &str) {
    let controller_principal = principal(CONTROLLER_PRINCIPAL);
    pin_critical(
        harness,
        &controller_principal,
        BusAction::Emit,
        path,
        schemas::cover(),
    );
    pin_critical(
        harness,
        &controller_principal,
        BusAction::Receive,
        path,
        schemas::cover(),
    );
    pin_critical(
        harness,
        &PrincipalId::root(),
        BusAction::Receive,
        path,
        schemas::cover(),
    );
}

/// Normalized short HAP type of a `GET /accessories` service or characteristic object.
fn hap_type_of(item: &Value) -> Option<String> {
    item.get("type")
        .and_then(Value::as_str)
        .and_then(normalize_hap_uuid)
}

/// Every service of the accessory whose Accessory Information `Name` is `accessory_name`.
fn services_of(db: &Value, accessory_name: &str) -> Vec<Value> {
    let accessories = db
        .get("accessories")
        .and_then(Value::as_array)
        .expect("accessories array");
    let accessory = accessories
        .iter()
        .find(|accessory| {
            accessory
                .get("services")
                .and_then(Value::as_array)
                .is_some_and(|services| {
                    services.iter().any(|service| {
                        hap_type_of(service).as_deref() == Some(hap_uuid::ACCESSORY_INFORMATION)
                            && service
                                .get("characteristics")
                                .and_then(Value::as_array)
                                .is_some_and(|characteristics| {
                                    characteristics.iter().any(|characteristic| {
                                        hap_type_of(characteristic).as_deref()
                                            == Some(hap_uuid::NAME)
                                            && characteristic
                                                .get("value")
                                                .and_then(Value::as_str)
                                                .is_some_and(|shown| {
                                                    // The bridge shows words made from a
                                                    // device's path (`door` -> `Door`).
                                                    shown == accessory_name
                                                        || shown
                                                            == totem_adapter_homekit::labels::words_from_path(
                                                                accessory_name,
                                                            )
                                                })
                                    })
                                })
                    })
                })
        })
        .unwrap_or_else(|| panic!("no accessory named '{accessory_name}'"));
    accessory
        .get("services")
        .and_then(Value::as_array)
        .expect("services array")
        .clone()
}

fn service_types_of(db: &Value, accessory_name: &str) -> Vec<String> {
    services_of(db, accessory_name)
        .iter()
        .filter_map(hap_type_of)
        .collect()
}

fn characteristics_of(db: &Value, accessory_name: &str, service_type: &str) -> Vec<Value> {
    services_of(db, accessory_name)
        .iter()
        .filter(|service| hap_type_of(service).as_deref() == Some(service_type))
        .flat_map(|service| {
            service
                .get("characteristics")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

fn characteristic_types_of(db: &Value, accessory_name: &str, service_type: &str) -> Vec<String> {
    characteristics_of(db, accessory_name, service_type)
        .iter()
        .filter_map(hap_type_of)
        .collect()
}

fn characteristic_value(
    db: &Value,
    accessory_name: &str,
    service_type: &str,
    characteristic_type: &str,
) -> Value {
    characteristics_of(db, accessory_name, service_type)
        .iter()
        .find(|characteristic| hap_type_of(characteristic).as_deref() == Some(characteristic_type))
        .and_then(|characteristic| characteristic.get("value").cloned())
        .unwrap_or_else(|| {
            panic!("accessory '{accessory_name}' has no {service_type}/{characteristic_type}")
        })
}

/// Normalized HAP type of the characteristic addressed by `(aid, iid)`.
fn characteristic_type_at(db: &Value, aid: u64, iid: u64) -> Option<String> {
    db.get("accessories")?
        .as_array()?
        .iter()
        .filter(|accessory| accessory.get("aid").and_then(Value::as_u64) == Some(aid))
        .flat_map(|accessory| {
            accessory
                .get("services")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        })
        .flat_map(|service| {
            service
                .get("characteristics")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        })
        .find(|characteristic| characteristic.get("iid").and_then(Value::as_u64) == Some(iid))
        .and_then(|characteristic| hap_type_of(&characteristic))
}

/// Opens a SECOND, independent encrypted HAP-IP session against the bridge and
/// returns its live `GET /accessories` database.
async fn fetch_bridge_accessories(
    addr: SocketAddr,
    store: &Arc<dyn ControllerPairingStore>,
) -> Value {
    let accessory = store
        .primary_accessory()
        .expect("the controller must hold a pairing");
    let db = tokio::time::timeout(SYNC_TIMEOUT, async {
        let client = HapClient::connect(addr, local_only_policy(), store.identity())
            .await
            .expect("second HAP session connect");
        client
            .pair_verify(&accessory.accessory_id, &accessory.ltpk)
            .await
            .expect("second HAP session Pair-Verify");
        let db = client
            .get_accessories()
            .await
            .expect("second HAP session GET /accessories");
        drop(client);
        db
    })
    .await
    .expect("the second HAP session must be bounded");
    db
}

type Capture = Arc<Mutex<Vec<u8>>>;
type Captures = Arc<Mutex<Vec<Capture>>>;

/// Maximum plaintext bytes captured per proxied connection.
const MAX_CAPTURE_BYTES: usize = 64 * 1024;

async fn pump(
    mut source: OwnedReadHalf,
    mut sink: OwnedWriteHalf,
    capture: Option<Capture>,
    cancel: CancellationToken,
) {
    let mut buffer = [0u8; 4096];
    loop {
        let read = tokio::select! {
            () = cancel.cancelled() => return,
            result = source.read(&mut buffer) => match result {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            },
        };
        if let Some(capture) = &capture {
            let mut guard = capture.lock();
            if guard.len() < MAX_CAPTURE_BYTES {
                let room = MAX_CAPTURE_BYTES - guard.len();
                guard.extend_from_slice(&buffer[..read.min(room)]);
            }
        }
        if sink.write_all(&buffer[..read]).await.is_err() {
            break;
        }
    }
    let _ = sink.shutdown().await;
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Loopback proxy recording the plaintext prefix of every client -> accessory
/// connection.
///
/// `POST /pair-setup` and `POST /pair-verify` are the only plaintext HAP requests
/// (HAP R2 Sections 5.6 and 5.7); everything after Pair-Verify M4 is ChaCha20-Poly1305
/// ciphertext, so scanning the captured prefix distinguishes a re-verify from a
/// re-pair without a realistic false positive. Captures are registered as soon as a
/// connection is accepted, so a live session is inspectable too.
struct InspectingProxy {
    addr: SocketAddr,
    captures: Captures,
    connections: Arc<AtomicUsize>,
    cancel: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl InspectingProxy {
    async fn start(target: SocketAddr) -> Self {
        let listener = bind_ephemeral_listener().await;
        let addr = listener.local_addr().expect("proxy address");
        let captures: Captures = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let tasks: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let cancel = CancellationToken::new();

        let accept_cancel = cancel.clone();
        let accept_captures = Arc::clone(&captures);
        let accept_connections = Arc::clone(&connections);
        let accept_tasks = Arc::clone(&tasks);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = accept_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((inbound, _)) = accepted else { break };
                        let connected = tokio::time::timeout(
                            Duration::from_secs(2),
                            TcpStream::connect(target),
                        )
                        .await;
                        let Ok(Ok(outbound)) = connected else {
                            // The bridge is down: the controller sees a closed socket.
                            continue;
                        };
                        let _ = inbound.set_nodelay(true);
                        let _ = outbound.set_nodelay(true);
                        accept_connections.fetch_add(1, Ordering::SeqCst);

                        let capture: Capture = Arc::new(Mutex::new(Vec::new()));
                        accept_captures.lock().push(Arc::clone(&capture));
                        let task_cancel = accept_cancel.clone();
                        let handle = tokio::spawn(async move {
                            let (inbound_read, inbound_write) = inbound.into_split();
                            let (outbound_read, outbound_write) = outbound.into_split();
                            let upstream = pump(
                                inbound_read,
                                outbound_write,
                                Some(capture),
                                task_cancel.clone(),
                            );
                            let downstream = pump(
                                outbound_read,
                                inbound_write,
                                None,
                                task_cancel.clone(),
                            );
                            let _ = tokio::join!(upstream, downstream);
                        });
                        accept_tasks.lock().push(handle);
                    }
                }
            }
        });

        Self {
            addr,
            captures,
            connections,
            cancel,
            accept_task: Some(accept_task),
            tasks,
        }
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Snapshot of every connection's captured client -> accessory prefix, in
    /// connection order.
    fn captures(&self) -> Vec<Vec<u8>> {
        let handles = self.captures.lock().clone();
        handles
            .iter()
            .map(|capture| capture.lock().clone())
            .collect()
    }

    /// Cancels and joins/aborts every task this proxy spawned.
    async fn stop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        for task in std::mem::take(&mut *self.tasks.lock()) {
            task.abort();
        }
    }
}

impl Drop for InspectingProxy {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        for task in std::mem::take(&mut *self.tasks.lock()) {
            task.abort();
        }
    }
}

/// Mounts the full demo adapter, pins the Critical `cover@1` grants and boots a real
/// HAP-IP bridge on an ephemeral loopback port.
async fn boot_full_bridge(
    setup_code: &str,
) -> (
    Arc<TestHarness>,
    Arc<Mutex<FullDemoState>>,
    Arc<InMemoryPairingStore>,
    SocketAddr,
) {
    let harness = Arc::new(TestHarness::new());
    let state = Arc::new(Mutex::new(FullDemoState::default()));
    let demo = build_full_demo_adapter(Arc::clone(&state)).expect("full demo adapter");
    harness
        .mount_app(Arc::new(demo))
        .await
        .expect("mount full demo adapter");
    pin_cover_grants(&harness, "/rooms/garage/door");

    let store = Arc::new(
        InMemoryPairingStore::new("AA:BB:CC:DD:EE:FF", setup_code).expect("pairing store"),
    );
    let listener = bind_ephemeral_listener().await;
    let addr = boot_bridge_with(&harness, listener, Arc::clone(&store), full_registry()).await;
    (harness, state, store, addr)
}

/// Requirement 1 + 2: every service the Controller now supports is projected from a
/// paired bridge over a real encrypted session, and the two historical HAP UUID
/// mistakes (`40` vs `41`, `6B` vs `7C`) are explicitly refused.
#[tokio::test]
async fn projects_every_supported_service_from_a_paired_bridge() {
    const SETUP_CODE: &str = "811-22-333";

    let (bridge_harness, _demo_state, _bridge_store, bridge_addr) =
        boot_full_bridge(SETUP_CODE).await;

    // The controller bus must exist before the adapter is built so its schema Grants
    // predate the `/system/bus` mount (Totem ordering).
    let controller_harness = TestHarness::new();
    let store = controller_store("totem-controller-full-projection");
    let controller = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(bridge_addr).with_setup_code(SETUP_CODE),
        Arc::clone(&store),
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

    // --- Every projected Thing exists ---
    let projected = mounted_paths(&controller_harness, "/homekit/**");
    for expected in [
        "/homekit/door",
        "/homekit/lamp",
        "/homekit/fan",
        "/homekit/outlet",
        "/homekit/sensor",
        "/homekit/blind",
    ] {
        assert!(
            projected.iter().any(|path| path == expected),
            "expected controller Thing '{expected}' in {projected:?}"
        );
    }
    assert_eq!(
        projected
            .iter()
            .filter(|path| path.starts_with("/homekit/presence-svc"))
            .count(),
        2,
        "MotionSensor (85) and OccupancySensor (86) must project two distinct Things: {projected:?}"
    );
    // The legacy Fan UUID `40` must never become a Thing at all.
    assert!(
        !projected.iter().any(|path| path == "/homekit/legacy-fan"),
        "HAP service 40 (legacy Fan) must never be projected as a garage door: {projected:?}"
    );

    // --- Occupancy Sensor (86) -> occupancy@1, DISTINCT from motion@1 (85) ---
    let motion_fact = controller_harness
        .next_fact_matching("/homekit/**", motion(), FACT_TIMEOUT)
        .await
        .expect("initial motion@1 Fact");
    let occupancy_fact = controller_harness
        .next_fact_matching("/homekit/**", schemas::occupancy(), FACT_TIMEOUT)
        .await
        .expect("initial occupancy@1 Fact");
    assert_ne!(
        motion_fact.path.as_str(),
        occupancy_fact.path.as_str(),
        "motion@1 and occupancy@1 must never collapse into one Thing"
    );
    assert_eq!(motion_fact.payload, json!({ "detected": false }));
    assert_eq!(occupancy_fact.payload, json!({ "occupied": false }));
    for (path, expected, forbidden) in [
        (motion_fact.path.as_str(), motion(), schemas::occupancy()),
        (occupancy_fact.path.as_str(), schemas::occupancy(), motion()),
    ] {
        let thing_id = controller_harness
            .bus()
            .paths()
            .resolve(&Path::new(path).expect("projected path"))
            .expect("projected Thing");
        let record = controller_harness
            .bus()
            .paths()
            .get(thing_id)
            .expect("projected Thing record");
        assert!(
            record.schemas_emitted.contains(&expected),
            "{path} must emit {expected}"
        );
        assert!(
            !record.schemas_emitted.contains(&forbidden),
            "{path} must never emit {forbidden}"
        );
    }

    // --- Colour Lightbulb (43) -> color@1 and color_temp@1 ---
    let color_fact = controller_harness
        .next_fact_matching("/homekit/lamp", color(), FACT_TIMEOUT)
        .await
        .expect("initial color@1 Fact");
    assert_eq!(color_fact.payload, json!({ "hue": 0.0, "saturation": 0.0 }));
    let color_temp_fact = controller_harness
        .next_fact_matching("/homekit/lamp", schemas::color_temp(), FACT_TIMEOUT)
        .await
        .expect("initial color_temp@1 Fact");
    assert_eq!(color_temp_fact.payload["mireds"], json!(250));
    assert_eq!(color_temp_fact.payload["kelvin"], json!(4000));
    let mireds = color_temp_fact.payload["mireds"]
        .as_u64()
        .expect("mireds integer");
    assert!(
        (MIN_COLOR_TEMPERATURE_MIREDS..=MAX_COLOR_TEMPERATURE_MIREDS).contains(&mireds),
        "ColorTemperature must stay inside the HAP 140..=500 mired range"
    );

    // --- Fan v2 (B7) -> fan@1 ---
    let fan_fact = controller_harness
        .next_fact_matching("/homekit/fan", fan(), FACT_TIMEOUT)
        .await
        .expect("initial fan@1 Fact");
    // `Active` (B0) and `RotationSpeed` (29) are always present; `RotationDirection`
    // (28), `SwingMode` (B6), `CurrentFanState` (AF) and `TargetFanState` (BF) are
    // optional, so they only appear when the accessory advertises them.
    assert_eq!(fan_fact.payload["on"], json!(false));
    assert_eq!(fan_fact.payload["speed"], json!(0.0));
    for optional in ["direction", "swing", "state", "mode"] {
        if let Some(value) = fan_fact.payload.get(optional) {
            assert!(
                !value.is_null(),
                "an advertised fan characteristic must never project a null {optional}"
            );
        }
    }
    if fan_fact.payload.get("direction").is_some() {
        assert_eq!(fan_fact.payload["direction"], json!("clockwise"));
    }
    if fan_fact.payload.get("swing").is_some() {
        assert_eq!(fan_fact.payload["swing"], json!(false));
    }

    // --- Outlet (47) -> outlet@1 ---
    let outlet_fact = controller_harness
        .next_fact_matching("/homekit/outlet", outlet(), FACT_TIMEOUT)
        .await
        .expect("initial outlet@1 Fact");
    assert_eq!(outlet_fact.payload, json!({ "on": false, "in_use": false }));

    // --- Battery Service (96) -> battery@1, emitted and never writable ---
    let battery_fact = controller_harness
        .next_fact_matching("/homekit/sensor", battery(), FACT_TIMEOUT)
        .await
        .expect("initial battery@1 Fact");
    assert_eq!(
        battery_fact.payload,
        json!({ "level": 100, "charging": false, "low": false })
    );
    let battery_thing = controller_harness
        .bus()
        .paths()
        .resolve(&Path::new("/homekit/sensor").expect("static path"))
        .expect("battery Thing");
    assert!(
        controller_harness
            .bus()
            .paths()
            .get(battery_thing)
            .expect("battery Thing record")
            .schemas_accepted
            .is_empty(),
        "BatteryService is read-only: battery@1 must never be accepted as a Request"
    );
    let battery_write = tokio::time::timeout(
        CONTROL_TIMEOUT,
        controller_harness.request("/homekit/sensor", battery(), json!({ "level": 42 })),
    )
    .await
    .expect("a battery@1 Request must be bounded");
    if let Ok(event) = &battery_write {
        assert!(
            !matches!(event.kind, EventKind::Response { .. }),
            "battery@1 must never be answered as a successful write"
        );
    }

    // --- Window Covering (8C) -> blind@1 ---
    let blind_fact = controller_harness
        .next_fact_matching("/homekit/blind", blind(), FACT_TIMEOUT)
        .await
        .expect("initial blind@1 Fact");
    // Position, target position and travel state are always present; tilt and
    // obstruction are optional HAP characteristics, so they only appear when the
    // accessory advertises them.
    assert_eq!(blind_fact.payload["position"], json!(0.0));
    assert_eq!(blind_fact.payload["target_position"], json!(0.0));
    assert_eq!(blind_fact.payload["state"], json!("stopped"));
    for optional in [
        "obstructed",
        "tilt",
        "target_tilt",
        "vertical_tilt",
        "target_vertical_tilt",
    ] {
        if let Some(value) = blind_fact.payload.get(optional) {
            assert!(
                !value.is_null(),
                "an advertised covering characteristic must never project a null {optional}"
            );
        }
    }
    // A level tilt (0 arcdegrees) normalizes to the 0.5 midpoint.
    if blind_fact.payload.get("tilt").is_some() {
        assert_eq!(blind_fact.payload["tilt"], json!(0.5));
    }
    if blind_fact.payload.get("obstructed").is_some() {
        assert_eq!(blind_fact.payload["obstructed"], json!(false));
    }

    // --- Garage Door Opener (41) -> cover@1 with obstruction and target state ---
    // `cover@1` is Critical, so its retained Fact only becomes observable once the
    // Controller's Emit/Receive grants are pinned; the authoritative push then comes
    // from the bridge as an encrypted `EVENT/1.0` frame.
    pin_controller_cover(&controller_harness, "/homekit/door");
    controller_harness.drain_events();
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
            "/rooms/garage/door",
            schemas::cover(),
            json!({ "state": "closing", "obstructed": true, "target_state": "open" }),
        )
        .expect("emit garage door state on the bridge bus");
    let cover_fact = controller_harness
        .next_fact_matching("/homekit/door", schemas::cover(), FACT_TIMEOUT)
        .await
        .expect("EVENT/1.0 cover@1 Fact");
    assert_eq!(cover_fact.payload["state"], json!("closing"));
    assert_eq!(cover_fact.payload["position"], json!(0.5));
    assert_eq!(cover_fact.payload["obstructed"], json!(true));
    assert_eq!(cover_fact.payload["target_state"], json!("open"));

    // --- Second, independent encrypted session: what the bridge really advertises ---
    let db = fetch_bridge_accessories(bridge_addr, &store).await;

    assert!(
        service_types_of(&db, "door").contains(&hap_uuid::GARAGE_DOOR_OPENER.to_string()),
        "the bridge must advertise GarageDoorOpener (41) for cover@1"
    );
    for characteristic in [
        hap_uuid::CURRENT_DOOR_STATE,
        hap_uuid::TARGET_DOOR_STATE,
        hap_uuid::OBSTRUCTION_DETECTED,
    ] {
        assert!(
            characteristic_types_of(&db, "door", hap_uuid::GARAGE_DOOR_OPENER)
                .contains(&characteristic.to_string()),
            "the garage door service must carry {characteristic}"
        );
    }

    let presence_services = service_types_of(&db, "presence");
    assert!(presence_services.contains(&hap_uuid::MOTION_SENSOR.to_string()));
    assert!(presence_services.contains(&hap_uuid::OCCUPANCY_SENSOR.to_string()));

    assert!(service_types_of(&db, "lamp").contains(&hap_uuid::LIGHTBULB.to_string()));
    for characteristic in [
        hap_uuid::ON,
        hap_uuid::BRIGHTNESS,
        hap_uuid::HUE,
        hap_uuid::SATURATION,
        hap_uuid::COLOR_TEMPERATURE,
    ] {
        assert!(
            characteristic_types_of(&db, "lamp", hap_uuid::LIGHTBULB)
                .contains(&characteristic.to_string()),
            "the colour lightbulb must carry {characteristic}"
        );
    }
    assert!(service_types_of(&db, "fan").contains(&hap_uuid::FAN.to_string()));
    assert!(service_types_of(&db, "outlet").contains(&hap_uuid::OUTLET.to_string()));
    assert!(service_types_of(&db, "sensor").contains(&hap_uuid::BATTERY_SERVICE.to_string()));

    // The hostile shapes really reached the Controller over the wire.
    let legacy_services = service_types_of(&db, "legacy-fan");
    assert!(
        legacy_services.contains(&"40".to_string()),
        "the bridge must advertise the legacy Fan UUID 40 for this assertion to mean anything"
    );
    assert!(!legacy_services.contains(&hap_uuid::GARAGE_DOOR_OPENER.to_string()));
    let blind_characteristics = characteristic_types_of(&db, "blind", hap_uuid::WINDOW_COVERING);
    assert!(blind_characteristics.contains(&hap_uuid::TARGET_POSITION.to_string()));
    assert!(
        blind_characteristics.contains(&"6B".to_string()),
        "the bridge must advertise the bogus 6B characteristic for this assertion to mean anything"
    );

    // The battery write attempt above must not have changed the bridge.
    assert_eq!(
        characteristic_value(
            &db,
            "sensor",
            hap_uuid::BATTERY_SERVICE,
            hap_uuid::BATTERY_LEVEL
        ),
        json!(100)
    );

    // --- Re-project the LIVE database: 40 is never a garage door, 6B is never TargetPosition ---
    let prefix = Path::new("/homekit").expect("static prefix");
    let projection = Projection::parse(&db, &prefix).expect("live accessory database projects");
    for thing in projection.things() {
        assert_ne!(
            thing.path.as_str(),
            "/homekit/legacy-fan",
            "HAP service 40 must never project a Thing"
        );
    }
    assert!(
        projection
            .write_plan(
                &Path::new("/homekit/legacy-fan").expect("static path"),
                &schemas::cover(),
                &json!({ "target_state": "open" }),
            )
            .is_none(),
        "the legacy Fan UUID must never accept a Critical cover@1 write"
    );

    let plan = projection
        .write_plan(
            &Path::new("/homekit/blind").expect("static path"),
            &blind(),
            &json!({ "position": 0.75 }),
        )
        .expect("blind@1 write plan");
    let items = plan.body["characteristics"]
        .as_array()
        .expect("characteristics array");
    assert_eq!(
        items.len(),
        1,
        "one Request must address exactly one characteristic"
    );
    let aid = items[0]["aid"].as_u64().expect("aid");
    let iid = items[0]["iid"].as_u64().expect("iid");
    assert_eq!(
        characteristic_type_at(&db, aid, iid).as_deref(),
        Some(hap_uuid::TARGET_POSITION),
        "a blind@1 write must address HAP TargetPosition (7C), never 6B"
    );
    assert_eq!(items[0]["value"], json!(75));

    bridge_harness.shutdown();
    controller_harness.shutdown();
}

/// Requirement 3: Totem Requests reach the accessory as the right HAP values and the
/// bridge's own state changes.
#[tokio::test]
async fn control_round_trips_reach_the_accessory_and_change_bridge_state() {
    const SETUP_CODE: &str = "822-33-444";

    let (bridge_harness, demo_state, _bridge_store, bridge_addr) =
        boot_full_bridge(SETUP_CODE).await;

    let controller_harness = TestHarness::new();
    let store = controller_store("totem-controller-control");
    let controller = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(bridge_addr).with_setup_code(SETUP_CODE),
        Arc::clone(&store),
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

    // --- Fan speed: HAP RotationSpeed (29) ---
    // A speed-only fan@1 write is *incomplete*, so the Controller never echoes it: any
    // fan@1 Fact observed afterwards can only have come from the bridge's own state
    // change pushed as an encrypted `EVENT/1.0` frame.
    controller_harness.drain_events();
    let fan_response = tokio::time::timeout(
        CONTROL_TIMEOUT,
        controller_harness.request("/homekit/fan", fan(), json!({ "speed": 66 })),
    )
    .await
    .expect("fan request must be bounded")
    .expect("fan request");
    assert!(matches!(fan_response.kind, EventKind::Response { .. }));
    assert_eq!(fan_response.payload, json!({ "speed": 66.0 }));
    assert_eq!(
        demo_state.lock().fan_speed,
        66.0,
        "the accessory must receive HAP RotationSpeed 66"
    );
    assert!(
        !demo_state.lock().fan_on,
        "a speed-only write must not actuate HAP Active"
    );
    let fan_fact = controller_harness
        .next_fact_matching("/homekit/fan", fan(), FACT_TIMEOUT)
        .await
        .expect("the bridge must push the new fan speed");
    assert_eq!(fan_fact.payload["speed"], json!(66.0));

    // --- Outlet On: HAP On (25) on the Outlet (47) service ---
    let outlet_response = tokio::time::timeout(
        CONTROL_TIMEOUT,
        controller_harness.request("/homekit/outlet", outlet(), json!({ "on": true })),
    )
    .await
    .expect("outlet request must be bounded")
    .expect("outlet request");
    assert!(matches!(outlet_response.kind, EventKind::Response { .. }));
    assert_eq!(outlet_response.payload, json!({ "on": true }));
    assert!(demo_state.lock().outlet_on);

    // --- Colour hue + saturation: HAP Hue (13) and Saturation (2F) ---
    let color_response = tokio::time::timeout(
        CONTROL_TIMEOUT,
        controller_harness.request(
            "/homekit/lamp",
            color(),
            json!({ "hue": 120.0, "saturation": 0.8 }),
        ),
    )
    .await
    .expect("colour request must be bounded")
    .expect("colour request");
    assert!(matches!(color_response.kind, EventKind::Response { .. }));
    assert_eq!(
        color_response.payload,
        json!({ "hue": 120.0, "saturation": 0.8 })
    );
    assert_eq!(demo_state.lock().hue, 120.0);
    // The accessory sits behind the Apple Home bridge, which speaks the same `color@1`.
    assert_eq!(demo_state.lock().saturation, 0.8);

    // --- Colour temperature: kelvin -> mireds, clamped into HAP 140..=500 ---
    let kelvin_response = tokio::time::timeout(
        CONTROL_TIMEOUT,
        controller_harness.request(
            "/homekit/lamp",
            schemas::color_temp(),
            json!({ "kelvin": 2000 }),
        ),
    )
    .await
    .expect("colour temperature request must be bounded")
    .expect("colour temperature request");
    assert_eq!(
        kelvin_response.payload,
        json!({ "mireds": 500, "kelvin": 2000 })
    );
    assert_eq!(demo_state.lock().color_temp_mireds, 500);
    assert_eq!(demo_state.lock().color_temp_kelvin, 2000);

    let mireds_response = tokio::time::timeout(
        CONTROL_TIMEOUT,
        controller_harness.request(
            "/homekit/lamp",
            schemas::color_temp(),
            json!({ "mireds": 100 }),
        ),
    )
    .await
    .expect("colour temperature request must be bounded")
    .expect("colour temperature request");
    let clamped = mireds_response.payload["mireds"]
        .as_u64()
        .expect("mireds integer");
    assert_eq!(clamped, MIN_COLOR_TEMPERATURE_MIREDS);
    assert!(
        (MIN_COLOR_TEMPERATURE_MIREDS..=MAX_COLOR_TEMPERATURE_MIREDS).contains(&clamped),
        "an out-of-range Request must be clamped into the HAP mired range"
    );
    assert_eq!(demo_state.lock().color_temp_mireds, clamped);

    // --- Window covering: the write must land on TargetPosition (7C), never 6B ---
    let blind_response = tokio::time::timeout(
        CONTROL_TIMEOUT,
        controller_harness.request("/homekit/blind", blind(), json!({ "position": 0.75 })),
    )
    .await
    .expect("blind request must be bounded")
    .expect("blind request");
    assert_eq!(blind_response.payload, json!({ "position": 0.75 }));
    assert_eq!(demo_state.lock().blind_target, Some(75));
    assert_eq!(
        demo_state.lock().odd_writes,
        0,
        "characteristic 6B must never be treated as TargetPosition"
    );
    assert_eq!(
        demo_state.lock().legacy_fan_writes,
        0,
        "the legacy Fan UUID 40 must never be written"
    );

    // --- Read the bridge's own state back over a second encrypted session ---
    let db = fetch_bridge_accessories(bridge_addr, &store).await;
    assert_eq!(
        characteristic_value(&db, "fan", hap_uuid::FAN, hap_uuid::ROTATION_SPEED),
        json!(66.0)
    );
    assert_eq!(
        characteristic_value(&db, "outlet", hap_uuid::OUTLET, hap_uuid::ON),
        json!(true)
    );
    assert_eq!(
        characteristic_value(&db, "lamp", hap_uuid::LIGHTBULB, hap_uuid::HUE),
        json!(120.0)
    );
    assert_eq!(
        characteristic_value(&db, "lamp", hap_uuid::LIGHTBULB, hap_uuid::SATURATION),
        json!(80.0)
    );
    assert_eq!(
        characteristic_value(
            &db,
            "lamp",
            hap_uuid::LIGHTBULB,
            hap_uuid::COLOR_TEMPERATURE
        ),
        json!(clamped)
    );
    assert_eq!(
        characteristic_value(
            &db,
            "blind",
            hap_uuid::WINDOW_COVERING,
            hap_uuid::TARGET_POSITION
        ),
        json!(75)
    );
    // `6B` is still advertised, but it was never the target of a write: the bridge's own
    // state extractor mirrors `target_position` into it, while a HAP write on `6B` would
    // have produced an `odd.request@1` Totem Request (asserted as `odd_writes == 0` above).
    assert!(
        characteristic_types_of(&db, "blind", hap_uuid::WINDOW_COVERING)
            .contains(&"6B".to_string()),
        "the bogus 6B characteristic must still be advertised"
    );

    bridge_harness.shutdown();
    controller_harness.shutdown();
}

/// Requirement 4: a forced re-verify runs a fresh Pair-Verify against the pinned LTPK,
/// never Pair-Setup, re-reads `/accessories`, re-mounts Things, re-subscribes and keeps
/// control working.
#[tokio::test]
async fn forced_reverify_never_pairs_and_keeps_the_session_usable() {
    const SETUP_CODE: &str = "833-44-555";

    let (bridge_harness, demo_state, _bridge_store, bridge_addr) =
        boot_full_bridge(SETUP_CODE).await;

    let mut proxy = InspectingProxy::start(bridge_addr).await;

    let controller_harness = TestHarness::new();
    let store = controller_store("totem-controller-reverify");
    let controller = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(proxy.addr)
            .with_setup_code(SETUP_CODE)
            .with_reconnect_backoff(Duration::from_millis(100), Duration::from_millis(400)),
        Arc::clone(&store),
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
    assert!(store.is_paired(), "the first synchronization must pair");

    let initial = proxy.captures();
    assert!(
        initial
            .iter()
            .any(|capture| contains(capture, b"/pair-setup")),
        "the initial synchronization must have run Pair-Setup"
    );

    // --- Forced re-verify ---
    controller_harness.drain_events();
    tokio::time::timeout(REVERIFY_TIMEOUT, controller.reverify())
        .await
        .expect("a forced re-verify must be answered")
        .expect("a forced re-verify must succeed");
    assert!(controller.is_synced());

    let captures = proxy.captures();
    assert!(
        captures.len() >= 2,
        "a forced re-verify must open a fresh connection"
    );
    for (index, capture) in captures.iter().enumerate().skip(1) {
        assert!(
            contains(capture, b"/pair-verify"),
            "connection {index} must complete a fresh Pair-Verify"
        );
        assert!(
            !contains(capture, b"/pair-setup"),
            "connection {index} must never run Pair-Setup"
        );
    }

    // `/accessories` was re-read and the projected Things re-mounted: the initial
    // updates are emitted again on the fresh session.
    let refetched = controller_harness
        .next_fact_matching("/homekit/sensor", battery(), FACT_TIMEOUT)
        .await
        .expect("a re-verify must re-read /accessories and re-emit initial Facts");
    assert_eq!(refetched.payload["level"], json!(100));
    assert_thing_mounted(&controller_harness, "/homekit/lamp");
    assert_thing_mounted(&controller_harness, "/homekit/door");

    // Subscriptions were re-sent: an `EVENT/1.0` push still reaches the Controller.
    bridge_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
            "/rooms/entry/sensor",
            battery(),
            json!({ "level": 42, "charging": true, "low": false }),
        )
        .expect("emit battery state on the bridge bus");
    let pushed = controller_harness
        .next_fact_matching("/homekit/sensor", battery(), FACT_TIMEOUT)
        .await
        .expect("a re-verify must re-subscribe to EVENT/1.0 pushes");
    assert_eq!(pushed.payload["level"], json!(42));

    // Control still works after the re-verify.
    let switch_response = tokio::time::timeout(
        CONTROL_TIMEOUT,
        controller_harness.request("/homekit/lamp", schemas::switch(), json!({ "on": true })),
    )
    .await
    .expect("switch request must be bounded")
    .expect("switch request");
    assert!(matches!(switch_response.kind, EventKind::Response { .. }));
    assert!(demo_state.lock().switch_on);

    // --- The re-verify really uses the PINNED AccessoryLTPK ---
    let paired = store
        .primary_accessory()
        .expect("the controller must hold a pairing");
    let mut tampered_ltpk = paired.ltpk;
    tampered_ltpk[0] ^= 0xFF;
    store
        .put_accessory(
            PairedAccessory::new(
                paired.accessory_id.clone(),
                tampered_ltpk,
                paired.label.clone(),
            )
            .expect("tampered pairing"),
        )
        .expect("store tampered pairing");

    let error = tokio::time::timeout(REVERIFY_TIMEOUT, controller.reverify())
        .await
        .expect("a forced re-verify must be answered")
        .expect_err("a tampered pinned LTPK must fail Pair-Verify");
    assert!(
        matches!(error, SdkError::Handler { .. }),
        "expected a handler error, got {error}"
    );

    store
        .put_accessory(paired)
        .expect("restore the pinned pairing");
    tokio::time::timeout(REVERIFY_TIMEOUT, controller.reverify())
        .await
        .expect("a forced re-verify must be answered")
        .expect("the restored pinned LTPK must verify again");
    assert!(controller.is_synced());

    proxy.stop().await;
    bridge_harness.shutdown();
    controller_harness.shutdown();
}

/// Requirement 5: a bridge restart on the same port with the same pairing store is
/// survived without re-pairing.
#[tokio::test]
async fn controller_reconnects_after_a_bridge_restart_without_re_pairing() {
    const SETUP_CODE: &str = "844-55-666";

    let (first_harness, _first_state, bridge_store, bridge_addr) =
        boot_full_bridge(SETUP_CODE).await;
    let port = bridge_addr.port();

    let mut proxy = InspectingProxy::start(bridge_addr).await;

    let controller_harness = TestHarness::new();
    let store = controller_store("totem-controller-restart");
    let controller = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(proxy.addr)
            .with_setup_code(SETUP_CODE)
            .with_reconnect_backoff(Duration::from_millis(100), Duration::from_millis(400)),
        Arc::clone(&store),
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
    assert_thing_mounted(&controller_harness, "/homekit/lamp");
    assert_thing_mounted(&controller_harness, "/homekit/blind");
    let paired_before = store
        .primary_accessory()
        .expect("the controller must hold a pairing");

    // --- Stop the bridge and start a new one on the same port ---
    first_harness.shutdown();
    let listener = bind_with_retry(port).await;

    let second_harness = Arc::new(TestHarness::new());
    let second_state = Arc::new(Mutex::new(FullDemoState::default()));
    let second_demo =
        build_full_demo_adapter(Arc::clone(&second_state)).expect("restarted demo adapter");
    second_harness
        .mount_app(Arc::new(second_demo))
        .await
        .expect("mount restarted demo adapter");
    pin_cover_grants(&second_harness, "/rooms/garage/door");
    let rebound = boot_bridge_with(
        &second_harness,
        listener,
        Arc::clone(&bridge_store),
        full_registry(),
    )
    .await;
    assert_eq!(
        rebound.port(),
        port,
        "the restarted bridge must listen on the same port"
    );

    // --- The Controller reconnects on its own ---
    tokio::time::timeout(SYNC_TIMEOUT, async {
        while proxy.connection_count() < 2 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the controller must reconnect to the restarted bridge");
    tokio::time::timeout(SYNC_TIMEOUT, async {
        while !controller.is_synced() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the controller must re-synchronize with the restarted bridge");

    // It re-projected the same Things ...
    let projected = mounted_paths(&controller_harness, "/homekit/**");
    for expected in [
        "/homekit/door",
        "/homekit/lamp",
        "/homekit/fan",
        "/homekit/outlet",
        "/homekit/sensor",
        "/homekit/blind",
    ] {
        assert!(
            projected.iter().any(|path| path == expected),
            "expected controller Thing '{expected}' after the restart in {projected:?}"
        );
    }
    assert_eq!(
        projected
            .iter()
            .filter(|path| path.starts_with("/homekit/presence-svc"))
            .count(),
        2,
        "the restarted bridge must re-project both presence services: {projected:?}"
    );
    // ... re-subscribed ...
    controller_harness.drain_events();
    second_harness
        .emit_as(
            &principal(DEMO_PRINCIPAL),
            "/rooms/entry/sensor",
            battery(),
            json!({ "level": 55, "charging": true, "low": false }),
        )
        .expect("emit battery state on the restarted bridge");
    let pushed = controller_harness
        .next_fact_matching("/homekit/sensor", battery(), FACT_TIMEOUT)
        .await
        .expect("the restarted bridge must push to the reconnected controller");
    assert_eq!(pushed.payload["level"], json!(55));
    // ... and never re-paired.
    for (index, capture) in proxy.captures().iter().enumerate().skip(1) {
        assert!(
            contains(capture, b"/pair-verify"),
            "connection {index} must Pair-Verify"
        );
        assert!(
            !contains(capture, b"/pair-setup"),
            "connection {index} must never re-pair"
        );
    }
    assert_eq!(store.list_accessories().len(), 1);
    let paired_after = store
        .primary_accessory()
        .expect("the controller must still hold its pairing");
    assert_eq!(paired_after.accessory_id, paired_before.accessory_id);
    assert_eq!(paired_after.ltpk, paired_before.ltpk);

    proxy.stop().await;
    second_harness.shutdown();
    controller_harness.shutdown();
}

/// Requirement 6: a hostile accessory database is rejected (or bounded) without
/// exhausting memory.
#[tokio::test]
async fn hostile_accessory_database_is_rejected_or_bounded() {
    const SETUP_CODE: &str = "855-66-777";

    // --- Over a REAL encrypted session: a service with too many characteristics ---
    let bridge_harness = Arc::new(TestHarness::new());
    let demo = build_hostile_demo_adapter().expect("hostile demo adapter");
    bridge_harness
        .mount_app(Arc::new(demo))
        .await
        .expect("mount hostile demo adapter");
    let bridge_store = Arc::new(
        InMemoryPairingStore::new("AA:BB:CC:DD:EE:FF", SETUP_CODE).expect("pairing store"),
    );
    let listener = bind_ephemeral_listener().await;
    let bridge_addr = boot_bridge_with(
        &bridge_harness,
        listener,
        Arc::clone(&bridge_store),
        hostile_registry(),
    )
    .await;

    let store = controller_store("totem-controller-hostile");
    let controller_harness = TestHarness::new();
    let controller = HomeKitControllerAdapter::build(
        HomeKitControllerConfig::new(bridge_addr)
            .with_setup_code(SETUP_CODE)
            .with_reconnect_backoff(Duration::from_millis(50), Duration::from_millis(200)),
        Arc::clone(&store),
    )
    .expect("controller adapter");
    controller_harness
        .mount_app(controller.app())
        .await
        .expect("mount controller adapter");

    // Pair-Setup and Pair-Verify both complete: the session itself is healthy and only
    // the accessory database is rejected.
    tokio::time::timeout(SYNC_TIMEOUT, async {
        while !store.is_paired() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("pairing against the hostile bridge must complete");

    let synced = tokio::time::timeout(Duration::from_secs(3), controller.wait_synced()).await;
    assert!(
        !matches!(synced, Ok(Ok(()))),
        "an oversized HAP service must never be projected"
    );
    assert!(!controller.is_synced());
    assert!(
        controller_harness
            .bus()
            .paths()
            .resolve(&Path::new("/homekit/hostile").expect("static path"))
            .is_none(),
        "no Thing may be mounted from a rejected accessory database"
    );

    // --- Bounded parsing of every other hostile shape ---
    let prefix = Path::new("/homekit").expect("static prefix");

    let too_many_accessories: Vec<Value> = (1..=(MAX_ACCESSORIES as u64 + 1))
        .map(|aid| json!({ "aid": aid, "services": [] }))
        .collect();
    assert!(
        matches!(
            Projection::parse(&json!({ "accessories": too_many_accessories }), &prefix),
            Err(ProjectionError::TooManyAccessories)
        ),
        "an oversized accessory list must be rejected"
    );

    let too_many_services: Vec<Value> = (0..=MAX_SERVICES_PER_ACCESSORY as u64)
        .map(|iid| json!({ "iid": iid + 1, "type": "49", "characteristics": [] }))
        .collect();
    assert!(
        matches!(
            Projection::parse(
                &json!({ "accessories": [{ "aid": 2, "services": too_many_services }] }),
                &prefix,
            ),
            Err(ProjectionError::TooManyServices { aid: 2 })
        ),
        "an oversized service list must be rejected"
    );

    let too_many_characteristics: Vec<Value> = (0..=MAX_CHARACTERISTICS_PER_SERVICE as u64)
        .map(|iid| {
            json!({ "iid": iid + 1, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] })
        })
        .collect();
    assert!(
        matches!(
            Projection::parse(
                &json!({ "accessories": [{
                    "aid": 2,
                    "services": [{
                        "iid": 8,
                        "type": "49",
                        "characteristics": too_many_characteristics
                    }]
                }] }),
                &prefix,
            ),
            Err(ProjectionError::TooManyCharacteristics { aid: 2, iid: 8 })
        ),
        "an oversized characteristic list must be rejected"
    );

    // Duplicate instance identifiers are bounded: the first occurrence wins and every
    // later duplicate is ignored instead of cross-contaminating the role/value tables.
    let duplicate_iids = json!({
        "accessories": [{
            "aid": 2,
            "services": [
                { "iid": 1, "type": "3E", "characteristics": [
                    { "iid": 5, "type": "23", "value": "Dupe", "perms": ["pr"] }
                ]},
                { "iid": 8, "type": "49", "characteristics": [
                    { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw", "ev"] }
                ]},
                { "iid": 8, "type": "41", "characteristics": [
                    { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] }
                ]}
            ]
        }]
    });
    let projection =
        Projection::parse(&duplicate_iids, &prefix).expect("duplicate iids must be tolerated");
    assert_eq!(projection.things().len(), 1);
    assert_eq!(projection.things()[0].path.as_str(), "/homekit/dupe");
    assert_eq!(
        projection.things()[0].schemas_emitted,
        vec![schemas::switch()]
    );
    assert!(
        projection
            .write_plan(
                &Path::new("/homekit/dupe").expect("static path"),
                &schemas::cover(),
                &json!({ "target_state": "open" }),
            )
            .is_none(),
        "a duplicated iid must never turn a Switch into a Critical garage door"
    );

    bridge_harness.shutdown();
    controller_harness.shutdown();
}
