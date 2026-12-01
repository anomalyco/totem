//! End-to-end integration and security regression tests for `totem-adapter-homekit`.
//!
//! Exercises the real HAP-IP wire protocol over loopback TCP with a simulated
//! Apple Home controller client against `HomeKitBridgeAdapter` running under
//! hardened `totem_core::Supervisor`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use totem_adapter_homekit::{
    hap_uuid, ClientError, ControllerIdentity, FilePairingStore, HapControllerClient, HapStatus,
    HomeKitBridgeAdapter, HomeKitBridgeConfig, InMemoryAdvertiser, InMemoryPairingStore,
    PairingMethod, PairingPermissions, PairingStore, TlvErrorCode, TlvList, TlvTag,
    BRIDGE_ROOT_AID,
};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor, ThingId,
};

fn schema(name: &str) -> SchemaName {
    SchemaName::parse(name).expect("static schema name valid")
}

/// Registers standard test schemas on `bus` (hardened `totem-core` rejects unregistered schemas).
fn register_demo_schemas(bus: &EventBus) {
    let retained_schemas = [
        "switch@1",
        "brightness@1",
        "temperature@1",
        "humidity@1",
        "motion@1",
        "contact@1",
        "lock@1",
        "thermostat@1",
    ];
    for s in retained_schemas {
        let _ = bus
            .schemas()
            .register(Schema::new(schema(s), json!({ "type": "object" })).with_retained(true));
    }
    let request_schemas = [
        "switch.request@1",
        "brightness.request@1",
        "lock.request@1",
        "thermostat.request@1",
    ];
    for s in request_schemas {
        let _ = bus
            .schemas()
            .register(Schema::new(schema(s), json!({ "type": "object" })));
    }
}

/// Test Thing adapter owning `/rooms/living/lamp` (`switch@1` + `brightness@1`)
/// and `/rooms/living/temp` (`temperature@1`).
struct DemoHomeThingsAdapter {
    manifest: AdapterManifest,
    lamp_on: Arc<AtomicBool>,
    lamp_brightness: Arc<AtomicU64>,
    requests_received: Arc<AtomicUsize>,
    lamp_tid: Arc<parking_lot::RwLock<Option<ThingId>>>,
    temp_tid: Arc<parking_lot::RwLock<Option<ThingId>>>,
    ctx_slot: Arc<parking_lot::RwLock<Option<AdapterContext>>>,
}

impl DemoHomeThingsAdapter {
    fn new() -> Self {
        let principal = PrincipalId::new("/adapters/demo-home").unwrap();
        let owned_prefix = Path::new("/rooms").unwrap();
        let rooms_glob = PathGlob::new("/rooms/**").unwrap();
        let bus_path = Path::new("/system/bus").unwrap();

        let manifest = AdapterManifest {
            name: "demo-home-things".to_string(),
            version: "0.1.0".to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![
                schema("switch@1"),
                schema("brightness@1"),
                schema("temperature@1"),
            ],
            schemas_accepted: vec![schema("switch.request@1"), schema("brightness.request@1")],
            bus_grants: vec![
                Grant::new(
                    principal.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(rooms_glob.clone()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(rooms_glob),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal,
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(bus_path),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };

        Self {
            manifest,
            lamp_on: Arc::new(AtomicBool::new(false)),
            lamp_brightness: Arc::new(AtomicU64::new(0)),
            requests_received: Arc::new(AtomicUsize::new(0)),
            lamp_tid: Arc::new(parking_lot::RwLock::new(None)),
            temp_tid: Arc::new(parking_lot::RwLock::new(None)),
            ctx_slot: Arc::new(parking_lot::RwLock::new(None)),
        }
    }

    fn emit_temperature(&self, celsius: f64) {
        let ctx = self.ctx_slot.read().clone().expect("adapter started");
        let tid = self.temp_tid.read().expect("temp thing registered");
        ctx.emit(Event::fact(
            tid,
            Path::new("/rooms/living/temp").unwrap(),
            schema("temperature@1"),
            json!({ "celsius": celsius }),
            ctx.principal().clone(),
            Origin::Adapter,
        ))
        .expect("emit temperature fact");
    }

    fn emit_lamp_switch_fact(&self, on: bool) {
        self.lamp_on.store(on, Ordering::SeqCst);
        let ctx = self.ctx_slot.read().clone().expect("adapter started");
        let tid = self.lamp_tid.read().expect("lamp thing registered");
        ctx.emit(Event::fact(
            tid,
            Path::new("/rooms/living/lamp").unwrap(),
            schema("switch@1"),
            json!({ "on": on }),
            ctx.principal().clone(),
            Origin::Adapter,
        ))
        .expect("emit switch fact");
    }
}

#[async_trait]
impl Adapter for DemoHomeThingsAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let _ = ctx.register_schema(
            Schema::new(schema("switch@1"), json!({"type":"object"})).with_retained(true),
        );
        let _ = ctx.register_schema(
            Schema::new(schema("brightness@1"), json!({"type":"object"})).with_retained(true),
        );
        let _ = ctx.register_schema(
            Schema::new(schema("temperature@1"), json!({"type":"object"})).with_retained(true),
        );
        let _ = ctx.register_schema(Schema::new(
            schema("switch.request@1"),
            json!({"type":"object"}),
        ));
        let _ = ctx.register_schema(Schema::new(
            schema("brightness.request@1"),
            json!({"type":"object"}),
        ));

        let lamp_tid = ctx.register_thing(
            Path::new("/rooms/living/lamp")?,
            vec![schema("switch@1"), schema("brightness@1")],
            vec![schema("switch.request@1"), schema("brightness.request@1")],
        )?;
        let temp_tid = ctx.register_thing(
            Path::new("/rooms/living/temp")?,
            vec![schema("temperature@1")],
            vec![],
        )?;

        *self.lamp_tid.write() = Some(lamp_tid);
        *self.temp_tid.write() = Some(temp_tid);
        *self.ctx_slot.write() = Some(ctx.clone());

        let sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/rooms/living/lamp")?),
                SchemaPattern::Any,
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 32 },
        );

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let ev = delivery.event;
                    if let EventKind::Request { .. } = ev.kind {
                        self.requests_received.fetch_add(1, Ordering::SeqCst);
                        // Finding 6: adapter/bus-stamped provenance MUST be Adapter (never forged Human).
                        assert_eq!(ev.provenance.origin, Origin::Adapter);
                        if ev.schema == schema("switch.request@1") {
                            let on = ev.payload.get("on").and_then(Value::as_bool).unwrap_or(false);
                            self.lamp_on.store(on, Ordering::SeqCst);
                            let resp = Event::response_to(
                                &ev,
                                schema("switch@1"),
                                json!({ "on": on }),
                                ctx.principal().clone(),
                                Origin::Adapter,
                            );
                            let _ = ctx.emit(resp);
                        } else if ev.schema == schema("brightness.request@1") {
                            let level = ev.payload.get("level").and_then(Value::as_u64).unwrap_or(0);
                            self.lamp_brightness.store(level, Ordering::SeqCst);
                            let resp = Event::response_to(
                                &ev,
                                schema("brightness@1"),
                                json!({ "level": level }),
                                ctx.principal().clone(),
                                Origin::Adapter,
                            );
                            let _ = ctx.emit(resp);
                        }
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }
        Ok(())
    }
}

/// Test Lock adapter owning `/rooms/entry/front-lock` (`lock@1` + `lock.request@1`)
/// used to prove Grant denials block writes before reaching the owning adapter.
struct LockThingAdapter {
    manifest: AdapterManifest,
    requests_received: Arc<AtomicUsize>,
    lock_tid: Arc<parking_lot::RwLock<Option<ThingId>>>,
}

impl LockThingAdapter {
    fn new() -> Self {
        let principal = PrincipalId::new("/adapters/demo-lock").unwrap();
        let owned_prefix = Path::new("/rooms/entry").unwrap();
        let entry_glob = PathGlob::new("/rooms/entry/**").unwrap();
        let bus_path = Path::new("/system/bus").unwrap();

        let manifest = AdapterManifest {
            name: "demo-lock-thing".to_string(),
            version: "0.1.0".to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![schema("lock@1")],
            schemas_accepted: vec![schema("lock.request@1")],
            bus_grants: vec![
                Grant::new(
                    principal.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(entry_glob.clone()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(entry_glob),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    principal,
                    BusAction::RegisterSchema,
                    GrantTarget::ExactPath(bus_path),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };

        Self {
            manifest,
            requests_received: Arc::new(AtomicUsize::new(0)),
            lock_tid: Arc::new(parking_lot::RwLock::new(None)),
        }
    }
}

#[async_trait]
impl Adapter for LockThingAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let _ = ctx.register_schema(
            Schema::new(schema("lock@1"), json!({"type":"object"})).with_retained(true),
        );
        let _ = ctx.register_schema(Schema::new(
            schema("lock.request@1"),
            json!({"type":"object"}),
        ));
        let tid = ctx.register_thing(
            Path::new("/rooms/entry/front-lock")?,
            vec![schema("lock@1")],
            vec![schema("lock.request@1")],
        )?;
        *self.lock_tid.write() = Some(tid);

        let sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::ExactPath(Path::new("/rooms/entry/front-lock")?),
                SchemaPattern::Exact(schema("lock.request@1")),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 16 },
        );

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    if let EventKind::Request { .. } = delivery.event.kind {
                        self.requests_received.fetch_add(1, Ordering::SeqCst);
                        let resp = Event::response_to(
                            &delivery.event,
                            schema("lock@1"),
                            json!({ "locked": false }),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        );
                        let _ = ctx.emit(resp);
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }
        Ok(())
    }
}

async fn start_bridge_with_config(
    supervisor: &Arc<Supervisor>,
    config: HomeKitBridgeConfig,
    store: Arc<dyn PairingStore>,
    advertiser: Arc<InMemoryAdvertiser>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind port 0");
    let addr = listener.local_addr().unwrap();
    let adapter = Arc::new(
        HomeKitBridgeAdapter::with_listener(listener, config, store, advertiser).unwrap(),
    );
    let watcher = adapter.bound_addr_watcher();
    supervisor
        .start_root_adapter(adapter)
        .expect("start homekit bridge adapter");

    let _ = watcher.borrow();
    tokio::time::sleep(Duration::from_millis(40)).await;
    addr
}

async fn start_bridge(
    supervisor: &Arc<Supervisor>,
    store: Arc<dyn PairingStore>,
    advertiser: Arc<InMemoryAdvertiser>,
) -> SocketAddr {
    let config = HomeKitBridgeConfig {
        bridge_name: "Totem Test Bridge".to_string(),
        ..HomeKitBridgeConfig::default()
    };
    start_bridge_with_config(supervisor, config, store, advertiser).await
}

fn find_char_iid(accessories: &Value, accessory_name: &str, char_type: &str) -> Option<(u64, u64)> {
    let list = accessories.get("accessories")?.as_array()?;
    for acc in list {
        let aid = acc.get("aid")?.as_u64()?;
        let services = acc.get("services")?.as_array()?;
        let mut matches_name = false;
        for svc in services {
            if svc.get("type").and_then(Value::as_str) == Some(hap_uuid::ACCESSORY_INFORMATION) {
                if let Some(chars) = svc.get("characteristics").and_then(Value::as_array) {
                    for ch in chars {
                        if ch.get("type").and_then(Value::as_str) == Some(hap_uuid::NAME)
                            && ch.get("value").and_then(Value::as_str) == Some(accessory_name)
                        {
                            matches_name = true;
                        }
                    }
                }
            }
        }
        if !matches_name {
            continue;
        }
        for svc in services {
            if let Some(chars) = svc.get("characteristics").and_then(Value::as_array) {
                for ch in chars {
                    if ch.get("type").and_then(Value::as_str) == Some(char_type) {
                        return Some((aid, ch.get("iid")?.as_u64()?));
                    }
                }
            }
        }
    }
    None
}

#[test]
fn tlv8_large_fragmentation_roundtrip_over_255_bytes() {
    let blob: Vec<u8> = (0..770).map(|i| ((i * 37) % 256) as u8).collect();
    let mut tlv = TlvList::new();
    tlv.push_u8(TlvTag::STATE, 0x02)
        .push(TlvTag::PUBLIC_KEY, blob.clone())
        .push(TlvTag::SALT, vec![0x5A; 16]);

    let encoded = tlv.encode();
    let mut chunk_count = 0usize;
    let mut offset = 0usize;
    while offset < encoded.len() {
        let tag = encoded[offset];
        let len = encoded[offset + 1] as usize;
        if tag == TlvTag::PUBLIC_KEY {
            chunk_count += 1;
        }
        offset += 2 + len;
    }
    assert_eq!(chunk_count, 4);

    let decoded = TlvList::decode(&encoded).expect("reassemble fragmented TLV8");
    assert_eq!(decoded.require(TlvTag::PUBLIC_KEY).unwrap(), &blob[..]);
    assert_eq!(decoded.require(TlvTag::SALT).unwrap(), &[0x5A; 16]);
}

#[test]
fn default_scope_is_narrow_not_global_wildcard() {
    let cfg = HomeKitBridgeConfig::default();
    assert_eq!(cfg.scope.as_str(), "/rooms/**");
    let manifest = HomeKitBridgeAdapter::default_manifest(&cfg.scope);
    assert_eq!(manifest.principal_kind, PrincipalKind::Adapter);
    manifest.validate().expect("default manifest must pass core validation");
}

#[tokio::test]
async fn full_pair_setup_pair_verify_pairings_and_encrypted_session() {
    let bus = EventBus::new("homekit-test-bus-1");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let setup_code = "314-15-926";
    let store = Arc::new(InMemoryPairingStore::new("02:11:22:33:44:55", setup_code).unwrap());
    let advertiser = Arc::new(InMemoryAdvertiser::new());

    let addr = start_bridge(&supervisor, store.clone(), advertiser.clone()).await;

    // 1. Before pairing, mDNS TXT advertises sf=1 (discoverable/unpaired) and ci=2 (Bridge).
    let initial_ad = advertiser.latest().expect("initial mDNS ad published");
    let initial_txt = initial_ad.txt_records();
    assert_eq!(initial_txt.get("sf").map(String::as_str), Some("1"));
    assert_eq!(initial_txt.get("ci").map(String::as_str), Some("2"));
    assert_eq!(initial_ad.port, addr.port());

    // 2. Unverified client cannot access /accessories -> HTTP 470 Connection Authorization Required.
    let mut unverified =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"unverified-ios"))
            .await
            .unwrap();
    let (status, _) = unverified.get_accessories().await.unwrap();
    assert_eq!(status, 470);

    // 3. Unpaired POST /identify succeeds once (204), then rate-limits immediate spam (429).
    assert_eq!(unverified.post_identify().await.unwrap(), 204);
    assert_eq!(unverified.post_identify().await.unwrap(), 429);

    // 4. Wrong setup code fails Pair-Setup M4 with TlvErrorCode::Authentication.
    let err = unverified.pair_setup("000-00-000").await.unwrap_err();
    assert!(matches!(
        err,
        ClientError::PairingError(TlvErrorCode::Authentication)
    ));
    assert!(!store.is_paired());

    // 5. Full Pair-Setup (M1..M6) with correct setup code succeeds and persists controller LTPK.
    let ctrl_id = ControllerIdentity::generate(b"apple-home-primary-ios");
    let mut client = HapControllerClient::connect(addr, ctrl_id).await.unwrap();
    client.pair_setup(setup_code).await.expect("Pair-Setup M1..M6");
    assert!(store.is_paired());
    assert!(store.get_pairing(b"apple-home-primary-ios").is_some());

    // mDNS TXT immediately flips to sf=0 (paired).
    let paired_ad = advertiser.latest().unwrap();
    assert_eq!(
        paired_ad.txt_records().get("sf").map(String::as_str),
        Some("0")
    );

    // 6. Reconnect on a fresh TCP socket and execute Pair-Verify (M1..M4) -> ChaCha20-Poly1305 session.
    let persisted_identity = client.identity().clone();
    let mut verified_client = HapControllerClient::connect(addr, persisted_identity)
        .await
        .unwrap();
    assert!(!verified_client.is_encrypted());
    verified_client
        .pair_verify()
        .await
        .expect("Pair-Verify M1..M4");
    assert!(verified_client.is_encrypted());

    // Once paired, POST /identify returns 400.
    assert_eq!(verified_client.post_identify().await.unwrap(), 400);

    // 7. Encrypted /pairings management: List -> Add second controller -> Verify as second -> Remove.
    let pairings = verified_client.list_pairings().await.unwrap();
    assert_eq!(pairings.len(), 1);
    assert_eq!(pairings[0].0, b"apple-home-primary-ios");
    assert_eq!(pairings[0].2, PairingPermissions::Admin);

    let mut second_id = ControllerIdentity::generate(b"apple-home-member-mac");
    second_id.accessory_ltpk = verified_client.identity().accessory_ltpk;
    verified_client
        .add_pairing(
            &second_id.id,
            &second_id.ltpk(),
            PairingPermissions::RegularUser,
        )
        .await
        .expect("AddPairing");

    let pairings = verified_client.list_pairings().await.unwrap();
    assert_eq!(pairings.len(), 2);

    let mut second_client = HapControllerClient::connect(addr, second_id.clone())
        .await
        .unwrap();
    second_client
        .pair_verify()
        .await
        .expect("second controller Pair-Verify");
    let (acc_status, _) = second_client.get_accessories().await.unwrap();
    assert_eq!(acc_status, 200);

    verified_client
        .remove_pairing(&second_id.id)
        .await
        .expect("RemovePairing");
    let pairings = verified_client.list_pairings().await.unwrap();
    assert_eq!(pairings.len(), 1);

    // Removed controller must be rejected on subsequent Pair-Verify.
    let mut removed_client = HapControllerClient::connect(addr, second_id).await.unwrap();
    let verify_err = removed_client.pair_verify().await.unwrap_err();
    assert!(matches!(
        verify_err,
        ClientError::PairingError(TlvErrorCode::Authentication)
    ));

    supervisor.shutdown_all();
}

#[tokio::test]
async fn accessories_put_request_and_live_event_1_0_push_notifications() {
    let bus = EventBus::new("homekit-test-bus-2");
    register_demo_schemas(&bus);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // Start DemoHomeThingsAdapter mounting /rooms/living/lamp and /rooms/living/temp.
    let demo = Arc::new(DemoHomeThingsAdapter::new());
    supervisor
        .start_root_adapter(Arc::clone(&demo) as Arc<dyn Adapter>)
        .expect("start demo home things adapter");
    tokio::time::sleep(Duration::from_millis(30)).await;

    let setup_code = "271-82-818";
    let store = Arc::new(InMemoryPairingStore::new("02:AA:BB:CC:DD:01", setup_code).unwrap());
    let advertiser = Arc::new(InMemoryAdvertiser::new());
    let addr = start_bridge(&supervisor, store, advertiser.clone()).await;

    // Pair-Setup + Pair-Verify simulated Apple Home controller.
    let mut client =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"ios-controller"))
            .await
            .unwrap();
    client.pair_setup(setup_code).await.unwrap();
    client.pair_verify().await.unwrap();

    // 1. GET /accessories reflects Bridge root (AID=1) + dynamically mounted Things (lamp + temp).
    let (status, accessories) = client.get_accessories().await.unwrap();
    assert_eq!(status, 200);
    let acc_list = accessories["accessories"].as_array().unwrap();
    assert_eq!(acc_list[0]["aid"].as_u64(), Some(BRIDGE_ROOT_AID));
    assert!(acc_list.len() >= 3, "expected bridge + lamp + temp");

    let (lamp_aid, lamp_on_iid) =
        find_char_iid(&accessories, "lamp", hap_uuid::ON).expect("lamp On characteristic");
    let (lamp_aid2, lamp_bright_iid) = find_char_iid(&accessories, "lamp", hap_uuid::BRIGHTNESS)
        .expect("lamp Brightness characteristic");
    assert_eq!(lamp_aid, lamp_aid2);
    let (temp_aid, temp_iid) = find_char_iid(&accessories, "temp", hap_uuid::CURRENT_TEMPERATURE)
        .expect("temp CurrentTemperature characteristic");

    // 2. Dynamically mount a brand-new Thing AFTER startup -> GET /accessories picks it up & bumps c#!
    let c_before = advertiser.latest().unwrap().config_number;
    bus.paths()
        .register(
            Path::new("/rooms/hallway/motion").unwrap(),
            vec![schema("motion@1")],
            vec![],
        )
        .unwrap();
    let (status2, accessories2) = client.get_accessories().await.unwrap();
    assert_eq!(status2, 200);
    assert!(find_char_iid(&accessories2, "motion", hap_uuid::MOTION_DETECTED).is_some());
    assert!(advertiser.latest().unwrap().config_number > c_before);

    // 3. Subscribe to EVENT/1.0 notifications for lamp On and temp CurrentTemperature.
    let (sub_status, _) = client
        .put_characteristics(&json!({
            "characteristics": [
                { "aid": lamp_aid, "iid": lamp_on_iid, "ev": true },
                { "aid": temp_aid, "iid": temp_iid, "ev": true }
            ]
        }))
        .await
        .unwrap();
    assert_eq!(sub_status, 204);

    // 4. PUT /characteristics emits correlated Totem Request events and updates the Thing!
    let (put_status, _) = client
        .put_characteristics(&json!({
            "characteristics": [
                { "aid": lamp_aid, "iid": lamp_on_iid, "value": true },
                { "aid": lamp_aid, "iid": lamp_bright_iid, "value": 75 }
            ]
        }))
        .await
        .unwrap();
    assert_eq!(put_status, 204);
    assert!(demo.lamp_on.load(Ordering::SeqCst));
    assert_eq!(demo.lamp_brightness.load(Ordering::SeqCst), 75);
    assert_eq!(demo.requests_received.load(Ordering::SeqCst), 2);

    // Verify GET /characteristics reads back updated values.
    let (get_status, chars_json) = client
        .get_characteristics(&format!(
            "{lamp_aid}.{lamp_on_iid},{lamp_aid}.{lamp_bright_iid}"
        ))
        .await
        .unwrap();
    assert_eq!(get_status, 200);
    assert_eq!(chars_json["characteristics"][0]["value"], json!(true));
    assert_eq!(chars_json["characteristics"][1]["value"], json!(75));

    // 5. When Totem emits a state Event, the bridge pushes an encrypted EVENT/1.0 notification!
    demo.emit_temperature(24.5);
    let temp_event = tokio::time::timeout(Duration::from_secs(2), client.recv_event())
        .await
        .expect("timed out waiting for temperature EVENT/1.0")
        .expect("decode temperature EVENT/1.0");
    assert_eq!(temp_event["characteristics"][0]["aid"], json!(temp_aid));
    assert_eq!(temp_event["characteristics"][0]["iid"], json!(temp_iid));
    assert_eq!(temp_event["characteristics"][0]["value"], json!(24.5));

    // Also test a state toggle originating from Totem (e.g., physical wall switch).
    demo.emit_lamp_switch_fact(false);
    let lamp_event = tokio::time::timeout(Duration::from_secs(2), client.recv_event())
        .await
        .expect("timed out waiting for lamp EVENT/1.0")
        .expect("decode lamp EVENT/1.0");
    assert_eq!(lamp_event["characteristics"][0]["aid"], json!(lamp_aid));
    assert_eq!(lamp_event["characteristics"][0]["iid"], json!(lamp_on_iid));
    assert_eq!(lamp_event["characteristics"][0]["value"], json!(false));

    supervisor.shutdown_all();
}

#[tokio::test]
async fn grant_denial_returns_hap_insufficient_privileges_without_bypassing_core() {
    let bus = EventBus::new("homekit-test-bus-3");
    register_demo_schemas(&bus);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    // Mount /rooms/entry/front-lock.
    let lock_adapter = Arc::new(LockThingAdapter::new());
    supervisor
        .start_root_adapter(Arc::clone(&lock_adapter) as Arc<dyn Adapter>)
        .expect("start lock adapter");
    tokio::time::sleep(Duration::from_millis(30)).await;

    let setup_code = "424-24-242";
    let store = Arc::new(InMemoryPairingStore::new("02:DE:AD:BE:EF:01", setup_code).unwrap());
    let advertiser = Arc::new(InMemoryAdvertiser::new());
    let addr = start_bridge(&supervisor, store, advertiser).await;

    // Install a monotone Deny grant blocking HomeKit bridge from submitting Request on /rooms/entry/**!
    let homekit_principal = PrincipalId::new("/adapters/homekit").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            homekit_principal,
            BusAction::Request,
            GrantTarget::PathGlob(PathGlob::new("/rooms/entry/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Deny,
            PrincipalId::root(),
        ))
        .expect("install deny grant");

    let mut client =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"ios-lock-test"))
            .await
            .unwrap();
    client.pair_setup(setup_code).await.unwrap();
    client.pair_verify().await.unwrap();

    // GET /accessories STILL shows front-lock (Receive grant is allowed).
    let (status, accessories) = client.get_accessories().await.unwrap();
    assert_eq!(status, 200);
    let (lock_aid, lock_target_iid) =
        find_char_iid(&accessories, "front-lock", hap_uuid::LOCK_TARGET_STATE)
            .expect("front-lock LockTargetState characteristic");

    // Attempting PUT /characteristics to unlock MUST fail with HTTP 207 + HAP status -70401!
    let (put_status, put_body) = client
        .put_characteristics(&json!({
            "characteristics": [
                { "aid": lock_aid, "iid": lock_target_iid, "value": 0 }
            ]
        }))
        .await
        .unwrap();
    assert_eq!(put_status, 207);
    let body = put_body.expect("207 Multi-Status body");
    assert_eq!(body["characteristics"][0]["aid"], json!(lock_aid));
    assert_eq!(body["characteristics"][0]["iid"], json!(lock_target_iid));
    assert_eq!(
        body["characteristics"][0]["status"],
        json!(HapStatus::InsufficientPrivileges.as_i32())
    );

    // Crucial security assertion: lock adapter NEVER received any Request event!
    assert_eq!(lock_adapter.requests_received.load(Ordering::SeqCst), 0);

    supervisor.shutdown_all();
}

#[test]
fn file_pairing_store_persists_keys_with_atomic_0600_mode_and_aids() {
    let dir = std::env::temp_dir().join(format!("totem-homekit-test-{}", uuid::Uuid::now_v7()));
    let path = dir.join("pairings.json");

    let store1 = FilePairingStore::load_or_create(
        &path,
        Some("02:01:02:03:04:05".to_string()),
        "123-45-678",
    )
    .expect("create file store");
    let pubkey1 = store1.bridge_identity().verifying_key().to_bytes();
    store1
        .put_pairing(totem_adapter_homekit::PairedController {
            id: b"persisted-controller".to_vec(),
            ltpk: [0x99u8; 32],
            permissions: PairingPermissions::Admin,
        })
        .expect("persist controller");

    let tid = ThingId::mint();
    store1.save_aid_assignment(tid, 7).expect("persist AID");

    // Finding 5: verify file mode is strictly 0600 on Unix and no temp files remain.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "pairing store file must be strictly 0600");
    }
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(entries.len(), 1, "no stray temp files should remain");

    // Reload from disk and verify bridge identity, controller LTPK, and AID survived intact.
    let store2 =
        FilePairingStore::load_or_create(&path, None, "999-99-999").expect("reload file store");
    assert_eq!(store2.bridge_identity().pairing_id, "02:01:02:03:04:05");
    assert_eq!(store2.bridge_identity().verifying_key().to_bytes(), pubkey1);
    assert_eq!(store2.setup_code(), "123-45-678");
    let loaded = store2
        .get_pairing(b"persisted-controller")
        .expect("controller persisted");
    assert_eq!(loaded.ltpk, [0x99u8; 32]);
    assert_eq!(store2.load_aid_assignments().get(&tid), Some(&7));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn all_eight_schema_projections_multi_frame_encrypted_accessories_and_no_route() {
    let bus = EventBus::new("homekit-test-bus-4");
    register_demo_schemas(&bus);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let mounts: Vec<(&str, Vec<&str>, Vec<&str>)> = vec![
        ("/rooms/room/switch", vec!["switch@1"], vec!["switch.request@1"]),
        (
            "/rooms/room/dimmer",
            vec!["switch@1", "brightness@1"],
            vec!["switch.request@1", "brightness.request@1"],
        ),
        ("/rooms/room/temp", vec!["temperature@1"], vec![]),
        ("/rooms/room/humidity", vec!["humidity@1"], vec![]),
        ("/rooms/room/motion", vec!["motion@1"], vec![]),
        ("/rooms/room/contact", vec!["contact@1"], vec![]),
        ("/rooms/room/lock", vec!["lock@1"], vec!["lock.request@1"]),
        (
            "/rooms/room/thermostat",
            vec!["thermostat@1"],
            vec!["thermostat.request@1"],
        ),
    ];
    for (p, emitted, accepted) in mounts {
        bus.paths()
            .register(
                Path::new(p).unwrap(),
                emitted.into_iter().map(schema).collect(),
                accepted.into_iter().map(schema).collect(),
            )
            .unwrap();
    }

    let setup_code = "555-66-777";
    let store = Arc::new(InMemoryPairingStore::new("02:88:77:66:55:44", setup_code).unwrap());
    let advertiser = Arc::new(InMemoryAdvertiser::new());
    let addr = start_bridge(&supervisor, store, advertiser).await;

    let mut client =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"ios-all-schemas"))
            .await
            .unwrap();
    client.pair_setup(setup_code).await.unwrap();
    client.pair_verify().await.unwrap();

    // GET /accessories returns 9 accessories (AID 1 root + 8 bridged Things), spanning >2 KiB
    // across multiple encrypted ChaCha20-Poly1305 frames!
    let (status, accessories) = client.get_accessories().await.unwrap();
    assert_eq!(status, 200);
    let serialized = serde_json::to_vec(&accessories).unwrap();
    assert!(
        serialized.len() > 2048,
        "expected multi-frame (>2 KiB) encrypted response, got {} bytes",
        serialized.len()
    );
    assert_eq!(accessories["accessories"].as_array().unwrap().len(), 9);

    assert!(find_char_iid(&accessories, "switch", hap_uuid::ON).is_some());
    assert!(find_char_iid(&accessories, "dimmer", hap_uuid::BRIGHTNESS).is_some());
    assert!(find_char_iid(&accessories, "temp", hap_uuid::CURRENT_TEMPERATURE).is_some());
    assert!(
        find_char_iid(&accessories, "humidity", hap_uuid::CURRENT_RELATIVE_HUMIDITY).is_some()
    );
    assert!(find_char_iid(&accessories, "motion", hap_uuid::MOTION_DETECTED).is_some());
    assert!(find_char_iid(&accessories, "contact", hap_uuid::CONTACT_SENSOR_STATE).is_some());
    assert!(find_char_iid(&accessories, "lock", hap_uuid::LOCK_TARGET_STATE).is_some());
    assert!(find_char_iid(&accessories, "thermostat", hap_uuid::TARGET_TEMPERATURE).is_some());

    // Writing to a Thing with no owning route returns HTTP 207 with HAP -70402 (ServiceCommunicationFailure).
    let (sw_aid, sw_iid) = find_char_iid(&accessories, "switch", hap_uuid::ON).unwrap();
    let (put_status, put_body) = client
        .put_characteristics(&json!({
            "characteristics": [{ "aid": sw_aid, "iid": sw_iid, "value": true }]
        }))
        .await
        .unwrap();
    assert_eq!(put_status, 207);
    assert_eq!(
        put_body.unwrap()["characteristics"][0]["status"],
        json!(HapStatus::ServiceCommunicationFailure.as_i32())
    );

    supervisor.shutdown_all();
}

/// Regression test for Fable 5.2 Finding #1 [High]:
/// A removed controller's ALREADY-OPEN encrypted session is cut off immediately
/// via CancellationToken AND per-request `store.get_pairing` check, preventing
/// any further reads or writes!
#[tokio::test]
async fn removed_controller_cut_off_immediately_on_open_session() {
    let bus = EventBus::new("homekit-test-bus-revocation");
    register_demo_schemas(&bus);
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let demo = Arc::new(DemoHomeThingsAdapter::new());
    supervisor
        .start_root_adapter(Arc::clone(&demo) as Arc<dyn Adapter>)
        .expect("start demo home things adapter");
    tokio::time::sleep(Duration::from_millis(30)).await;

    let setup_code = "777-88-999";
    let store = Arc::new(InMemoryPairingStore::new("02:CA:FE:BA:BE:01", setup_code).unwrap());
    let advertiser = Arc::new(InMemoryAdvertiser::new());
    let addr = start_bridge(&supervisor, store.clone(), advertiser).await;

    // Pair Admin controller and add RegularUser controller.
    let mut admin =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"admin-ios"))
            .await
            .unwrap();
    admin.pair_setup(setup_code).await.unwrap();
    admin.pair_verify().await.unwrap();

    let mut guest_id = ControllerIdentity::generate(b"guest-ipad");
    guest_id.accessory_ltpk = admin.identity().accessory_ltpk;
    admin
        .add_pairing(
            &guest_id.id,
            &guest_id.ltpk(),
            PairingPermissions::RegularUser,
        )
        .await
        .unwrap();

    // Open TWO concurrent verified encrypted sessions for the guest controller.
    let mut guest_conn_1 = HapControllerClient::connect(addr, guest_id.clone())
        .await
        .unwrap();
    guest_conn_1.pair_verify().await.unwrap();
    let mut guest_conn_2 = HapControllerClient::connect(addr, guest_id.clone())
        .await
        .unwrap();
    guest_conn_2.pair_verify().await.unwrap();

    let (status, accessories) = guest_conn_1.get_accessories().await.unwrap();
    assert_eq!(status, 200);
    let (lamp_aid, lamp_on_iid) = find_char_iid(&accessories, "lamp", hap_uuid::ON).unwrap();

    // Admin removes guest controller!
    admin.remove_pairing(&guest_id.id).await.unwrap();

    // Give cancellation token a brief tick to propagate, then attempt writes on BOTH open sessions.
    tokio::time::sleep(Duration::from_millis(20)).await;

    let res1 = guest_conn_1
        .put_characteristics(&json!({
            "characteristics": [{ "aid": lamp_aid, "iid": lamp_on_iid, "value": true }]
        }))
        .await;
    assert!(
        res1.is_err(),
        "removed controller's session #1 must be cut off immediately, got {res1:?}"
    );

    let res2 = guest_conn_2.get_accessories().await;
    assert!(
        res2.is_err(),
        "removed controller's session #2 must be cut off immediately, got {res2:?}"
    );

    // Crucial check: ZERO requests reached the lamp adapter after removal!
    assert_eq!(demo.requests_received.load(Ordering::SeqCst), 0);

    // Also prove per-request `store.get_pairing` blocks an open session even if removed
    // directly from the backing PairingStore without going through `/pairings`!
    let mut second_id = ControllerIdentity::generate(b"guest-2");
    second_id.accessory_ltpk = admin.identity().accessory_ltpk;
    admin
        .add_pairing(
            &second_id.id,
            &second_id.ltpk(),
            PairingPermissions::RegularUser,
        )
        .await
        .unwrap();
    let mut guest_conn_3 = HapControllerClient::connect(addr, second_id.clone())
        .await
        .unwrap();
    guest_conn_3.pair_verify().await.unwrap();
    assert_eq!(guest_conn_3.get_accessories().await.unwrap().0, 200);

    // Out-of-band removal directly from PairingStore (no CancellationToken fired yet).
    store.remove_pairing(&second_id.id).unwrap();
    let res3 = guest_conn_3
        .put_characteristics(&json!({
            "characteristics": [{ "aid": lamp_aid, "iid": lamp_on_iid, "value": true }]
        }))
        .await;
    assert!(
        res3.is_err(),
        "per-request store.get_pairing check must reject removed controller immediately, got {res3:?}"
    );
    assert_eq!(demo.requests_received.load(Ordering::SeqCst), 0);

    supervisor.shutdown_all();
}

/// Regression test for Fable 5.2 Finding #2 [High]:
/// `ThingId -> AID` assignments persist inside `PairingStore` across restarts so
/// changing the mounted Thing set NEVER renumbers bridged accessories!
#[tokio::test]
async fn persisted_aids_survive_restart_with_changed_thing_set() {
    let dir = std::env::temp_dir().join(format!("totem-homekit-aid-{}", uuid::Uuid::now_v7()));
    let store_path = dir.join("pairings.json");
    let setup_code = "618-03-398";

    let bus = EventBus::new("homekit-test-bus-aids");
    register_demo_schemas(&bus);

    // Mount Thing A and Thing B on the bus.
    let _tid_a = bus
        .paths()
        .register(
            Path::new("/rooms/alpha/lamp").unwrap(),
            vec![schema("switch@1")],
            vec![schema("switch.request@1")],
        )
        .unwrap();
    let _tid_b = bus
        .paths()
        .register(
            Path::new("/rooms/beta/sensor").unwrap(),
            vec![schema("temperature@1")],
            vec![],
        )
        .unwrap();

    // Boot #1 with FilePairingStore.
    let sup1 = Supervisor::new(Arc::clone(&bus));
    let store1 = Arc::new(
        FilePairingStore::load_or_create(
            &store_path,
            Some("02:AA:11:22:33:44".to_string()),
            setup_code,
        )
        .unwrap(),
    );
    let adv1 = Arc::new(InMemoryAdvertiser::new());
    let addr1 = start_bridge(&sup1, store1, adv1).await;

    let mut client1 =
        HapControllerClient::connect(addr1, ControllerIdentity::generate(b"ios-aid-test"))
            .await
            .unwrap();
    client1.pair_setup(setup_code).await.unwrap();
    client1.pair_verify().await.unwrap();
    let (_, acc1) = client1.get_accessories().await.unwrap();
    let (aid_a_before, _) = find_char_iid(&acc1, "lamp", hap_uuid::ON).unwrap();
    let (aid_b_before, _) =
        find_char_iid(&acc1, "sensor", hap_uuid::CURRENT_TEMPERATURE).unwrap();
    assert_ne!(aid_a_before, aid_b_before);

    let saved_identity = client1.identity().clone();
    sup1.shutdown_all();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Now change the Thing set while bridge is down: unmount A, keep B, mount new Thing C!
    bus.paths()
        .unmount(&Path::new("/rooms/alpha/lamp").unwrap())
        .unwrap();
    let _tid_c = bus
        .paths()
        .register(
            Path::new("/rooms/aaa/motion").unwrap(), // sorts lexicographically BEFORE beta!
            vec![schema("motion@1")],
            vec![],
        )
        .unwrap();

    // Boot #2 reloading the exact same FilePairingStore from disk.
    let sup2 = Supervisor::new(Arc::clone(&bus));
    let store2 = Arc::new(FilePairingStore::load_or_create(&store_path, None, setup_code).unwrap());
    let adv2 = Arc::new(InMemoryAdvertiser::new());
    let addr2 = start_bridge(&sup2, store2, adv2).await;

    let mut client2 = HapControllerClient::connect(addr2, saved_identity)
        .await
        .unwrap();
    client2.pair_verify().await.unwrap();
    let (_, acc2) = client2.get_accessories().await.unwrap();

    let (aid_b_after, _) =
        find_char_iid(&acc2, "sensor", hap_uuid::CURRENT_TEMPERATURE).unwrap();
    let (aid_c_after, _) = find_char_iid(&acc2, "motion", hap_uuid::MOTION_DETECTED).unwrap();

    // Thing B MUST keep its exact persisted AID, and new Thing C MUST NOT steal A's or B's AID!
    assert_eq!(aid_b_after, aid_b_before, "Thing B AID must never change across restarts");
    assert_ne!(aid_c_after, aid_a_before, "new Thing C must not steal unmounted Thing A's AID");
    assert_ne!(aid_c_after, aid_b_before);

    sup2.shutdown_all();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression test for Fable 5.2 Finding #4 [Medium]:
/// Removing the last Admin pairing automatically clears ALL remaining RegularUser
/// pairings, closes their open sessions, flips mDNS `sf=1`, and allows fresh Pair-Setup!
#[tokio::test]
async fn removing_last_admin_clears_regular_pairings_and_unpairs_cleanly() {
    let bus = EventBus::new("homekit-test-bus-last-admin");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let setup_code = "808-19-202";
    let store = Arc::new(InMemoryPairingStore::new("02:AD:00:00:00:01", setup_code).unwrap());
    let advertiser = Arc::new(InMemoryAdvertiser::new());
    let addr = start_bridge(&supervisor, store.clone(), advertiser.clone()).await;

    // Pair Admin and add a RegularUser controller.
    let admin_id = ControllerIdentity::generate(b"last-admin");
    let mut admin = HapControllerClient::connect(addr, admin_id.clone())
        .await
        .unwrap();
    admin.pair_setup(setup_code).await.unwrap();
    admin.pair_verify().await.unwrap();

    let mut guest_id = ControllerIdentity::generate(b"regular-user");
    guest_id.accessory_ltpk = admin.identity().accessory_ltpk;
    admin
        .add_pairing(
            &guest_id.id,
            &guest_id.ltpk(),
            PairingPermissions::RegularUser,
        )
        .await
        .unwrap();

    let mut guest = HapControllerClient::connect(addr, guest_id).await.unwrap();
    guest.pair_verify().await.unwrap();
    assert_eq!(guest.get_accessories().await.unwrap().0, 200);

    // Admin removes ITSELF (the last admin pairing).
    admin.remove_pairing(&admin_id.id).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 1. All pairings (including regular-user) MUST be cleared.
    assert!(!store.is_paired());
    assert!(store.list_pairings().is_empty());

    // 2. mDNS status flags flipped back to sf=1 (discoverable/unpaired).
    assert_eq!(
        advertiser.latest().unwrap().txt_records().get("sf").map(String::as_str),
        Some("1")
    );

    // 3. Regular user's open session MUST be terminated immediately.
    assert!(guest.get_accessories().await.is_err());

    // 4. Bridge is NOT wedged: a brand-new admin controller can Pair-Setup cleanly!
    let mut fresh =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"fresh-admin"))
            .await
            .unwrap();
    fresh
        .pair_setup(setup_code)
        .await
        .expect("fresh Pair-Setup must succeed after last admin removal");
    fresh.pair_verify().await.unwrap();
    assert_eq!(fresh.get_accessories().await.unwrap().0, 200);

    supervisor.shutdown_all();
}

/// Regression test for Fable 5.2 Finding #3 [Medium]:
/// Verifies connection cap, handshake timeout, and TTL expiration on the global Pair-Setup lease.
#[tokio::test]
async fn lan_dos_hardening_connection_cap_handshake_timeout_and_lease_ttl() {
    let bus = EventBus::new("homekit-test-bus-dos");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let setup_code = "135-79-246";
    let store = Arc::new(InMemoryPairingStore::new("02:D0:50:00:00:01", setup_code).unwrap());
    let advertiser = Arc::new(InMemoryAdvertiser::new());

    let config = HomeKitBridgeConfig {
        bridge_name: "DoS Hardened Bridge".to_string(),
        max_connections: 2,
        handshake_timeout: Duration::from_millis(900),
        pair_setup_lease_ttl: Duration::from_millis(400),
        ..HomeKitBridgeConfig::default()
    };
    let addr = start_bridge_with_config(&supervisor, config, store, advertiser).await;

    // 1. Connection cap (`max_connections = 2`): 2 active sockets saturate the cap, so
    //    a 3rd socket is immediately rejected/closed by the server without spawning a task.
    let hold1 = TcpStream::connect(addr).await.unwrap();
    let hold2 = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut excess = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    let excess_read =
        tokio::time::timeout(Duration::from_millis(300), tokio::io::AsyncReadExt::read(&mut excess, &mut buf))
            .await
            .expect("excess connection must be closed promptly");
    assert!(
        matches!(excess_read, Ok(0) | Err(_)),
        "3rd connection above max_connections=2 must be closed immediately, got {excess_read:?}"
    );

    // 2. Handshake timeout: idle unverified connections (`hold1`, `hold2`) are closed
    //    automatically after `handshake_timeout` (900ms).
    let mut hold1 = hold1;
    let n = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read(&mut hold1, &mut buf),
    )
    .await
    .expect("stalled connection should close before 3s")
    .unwrap_or(0);
    assert_eq!(
        n, 0,
        "stalled unverified connection must be closed on handshake timeout"
    );
    drop(hold1);
    drop(hold2);
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 3. Pair-Setup lease TTL: Peer 1 starts M1 and stalls; Peer 2 gets Busy immediately,
    //    then preempts the lease cleanly once the 400ms TTL expires!
    let mut peer1 =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"stalling-peer"))
            .await
            .unwrap();
    let mut m1 = TlvList::new();
    m1.push_u8(TlvTag::STATE, 0x01)
        .push_u8(TlvTag::METHOD, PairingMethod::PairSetup as u8);
    let m2_resp = peer1
        .send_request(
            "POST",
            "/pair-setup",
            Some("application/pairing+tlv8"),
            &m1.encode(),
        )
        .await
        .unwrap();
    assert_eq!(m2_resp.status, 200);

    let mut peer2 =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"legit-peer"))
            .await
            .unwrap();
    let busy_err = peer2.pair_setup(setup_code).await.unwrap_err();
    assert!(matches!(
        busy_err,
        ClientError::PairingError(TlvErrorCode::Busy)
    ));
    drop(peer2);

    // Wait for Peer 1's 400ms lease TTL to expire WITHOUT dropping Peer 1 first,
    // proving TTL preemption works even when the stalling TCP socket stays open!
    tokio::time::sleep(Duration::from_millis(450)).await;
    let mut peer2_retry =
        HapControllerClient::connect(addr, ControllerIdentity::generate(b"legit-peer"))
            .await
            .unwrap();
    peer2_retry
        .pair_setup(setup_code)
        .await
        .expect("Peer 2 must preempt expired Pair-Setup lease");

    drop(peer1);
    supervisor.shutdown_all();
}
