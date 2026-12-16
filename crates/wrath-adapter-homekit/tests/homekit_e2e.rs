//! End-to-end integration and security regression tests for `wrath-adapter-homekit`.
//!
//! Exercises the real HAP-IP wire protocol over loopback TCP with a simulated
//! Apple Home controller client against `HomeKitBridgeAdapter` running under
//! hardened `wrath_core::Supervisor`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ed25519_dalek::Signer as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use wrath_adapter_homekit::crypto::{
    chacha20_decrypt, chacha20_encrypt, hap_label_nonce, hkdf_sha512_32, SymmetricKey,
};
use wrath_adapter_homekit::http::{
    encode_hap_request, try_parse_client_message, HapClientMessage, CONTENT_TYPE_HAP_JSON,
    CONTENT_TYPE_TLV8,
};
use wrath_adapter_homekit::session::{HapFrameReader, HapFrameWriter};
use wrath_adapter_homekit::setup_uri::{
    decode_uri, format_setup_code, parse_setup_code, setup_hash, SetupPayload,
};
use wrath_adapter_homekit::{
    bind_hap_listener, hap_uuid, AdvertisedAddressScope, ClientError, ControllerIdentity,
    FilePairingStore, HapControllerClient, HapStatus,
    HomeKitBridgeAdapter, HomeKitBridgeConfig, InMemoryAdvertiser, InMemoryPairingStore,
    PairingMethod, PairingPermissions, PairingStore, TlvErrorCode, TlvList, TlvTag,
    BRIDGE_ROOT_AID,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, RouteFilter, SafetyClass, SandboxCapability, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Supervisor, ThingId,
};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

/// Explicit deadline applied to every network-touching await in this file.
///
/// No test may block forever on a socket: a hang is a defect, not a flake.
const DEADLINE: Duration = Duration::from_secs(5);

/// Whole-test watchdog for the pre-existing tests in this file, whose individual awaits are
/// not each wrapped. It bounds the entire test so none of them can hang.
const TEST_WATCHDOG: Duration = Duration::from_secs(30);

/// Bounds `fut` with [`DEADLINE`], failing the test instead of hanging.
async fn bounded<F>(fut: F) -> F::Output
where
    F: std::future::Future,
{
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("operation exceeded the explicit test deadline")
}

async fn assert_loopback_accepts(listener: &TcpListener, ip: IpAddr) {
    let addr = SocketAddr::new(ip, listener.local_addr().unwrap().port());
    let client = bounded(TcpStream::connect(addr)).await.unwrap();
    let (_, peer) = bounded(listener.accept()).await.unwrap();
    assert_eq!(peer.ip().to_canonical(), ip);
    assert_eq!(peer.port(), client.local_addr().unwrap().port());
}

#[tokio::test]
async fn hap_wildcard_accepts_every_advertised_family() {
    let (listener, scope) = bind_hap_listener("[::]:0".parse().unwrap()).unwrap();
    match scope {
        AdvertisedAddressScope::DualStack => {
            assert_loopback_accepts(&listener, Ipv6Addr::LOCALHOST.into()).await;
            assert_loopback_accepts(&listener, Ipv4Addr::LOCALHOST.into()).await;
        }
        AdvertisedAddressScope::Ipv4Only => {
            assert!(listener.local_addr().unwrap().is_ipv4());
            assert_loopback_accepts(&listener, Ipv4Addr::LOCALHOST.into()).await;
        }
        AdvertisedAddressScope::Ipv6Only => {
            assert_loopback_accepts(&listener, Ipv6Addr::LOCALHOST.into()).await;
        }
        AdvertisedAddressScope::Explicit(_) => panic!("wildcard bound a single address"),
    }
}

#[tokio::test]
async fn hap_legacy_ipv4_wildcard_stays_ipv4_only() {
    let (listener, scope) = bind_hap_listener("0.0.0.0:0".parse().unwrap()).unwrap();
    assert_eq!(scope, AdvertisedAddressScope::Ipv4Only);
    assert_eq!(listener.local_addr().unwrap().ip(), Ipv4Addr::UNSPECIFIED);
    assert_loopback_accepts(&listener, Ipv4Addr::LOCALHOST.into()).await;
}

/// Bounds a whole test body with [`TEST_WATCHDOG`], failing the test instead of hanging.
async fn watchdog<F>(fut: F) -> F::Output
where
    F: std::future::Future,
{
    tokio::time::timeout(TEST_WATCHDOG, fut)
        .await
        .expect("test exceeded its watchdog deadline")
}

fn schema(name: &str) -> SchemaName {
    SchemaName::parse(name).expect("static schema name valid")
}

/// Registers standard test schemas on `bus` (hardened `wrath-core` rejects unregistered schemas).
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
                        assert_eq!(ev.provenance().origin, Origin::Adapter);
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
                            let level = ev.payload["level"].as_f64().expect("normalized brightness");
                            self.lamp_brightness.store(level.to_bits(), Ordering::SeqCst);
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
        HomeKitBridgeAdapter::with_listener(listener, config, store, advertiser.clone()).unwrap(),
    );
    supervisor
        .start_root_adapter(adapter)
        .expect("start homekit bridge adapter");

    bounded(async {
        while advertiser.publish_count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    addr
}

async fn start_bridge(
    supervisor: &Arc<Supervisor>,
    store: Arc<dyn PairingStore>,
    advertiser: Arc<InMemoryAdvertiser>,
) -> SocketAddr {
    let config = HomeKitBridgeConfig {
        bridge_name: "Wrath Test Bridge".to_string(),
        ..HomeKitBridgeConfig::default()
    };
    start_bridge_with_config(supervisor, config, store, advertiser).await
}

/// Compares two HAP UUID spellings, accepting both the short hex form (`"25"`) and the
/// full canonical 128-bit form (`"00000025-0000-1000-8000-0026BB765291"`, HAP R2
/// Section 6.6.1) in any case.
fn type_matches(actual: &str, wanted: &str) -> bool {
    match (
        hap_uuid::normalize_uuid(actual),
        hap_uuid::normalize_uuid(wanted),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => actual == wanted,
    }
}

/// Returns the normalized short HAP type of a JSON `type` field, if it is a HAP UUID.
fn norm_type(value: &Value) -> Option<String> {
    hap_uuid::normalize_uuid(value.as_str()?)
}

/// Returns `true` when `services` contains an `Accessory Information` service whose
/// `Name` characteristic equals `accessory_name`.
fn accessory_named(services: &[Value], accessory_name: &str) -> bool {
    services.iter().any(|svc| {
        type_matches(
            svc.get("type").and_then(Value::as_str).unwrap_or_default(),
            hap_uuid::ACCESSORY_INFORMATION,
        ) && svc
            .get("characteristics")
            .and_then(Value::as_array)
            .is_some_and(|chars| {
                chars.iter().any(|ch| {
                    type_matches(
                        ch.get("type").and_then(Value::as_str).unwrap_or_default(),
                        hap_uuid::NAME,
                    ) && ch.get("value").and_then(Value::as_str).is_some_and(|shown| {
                        // Test devices have no name of their own, so Apple Home shows words
                        // made from the last part of their path (`front-lock` -> `Front Lock`).
                        shown == accessory_name
                            || shown == wrath_adapter_homekit::labels::words_from_path(accessory_name)
                    })
                })
            })
    })
}

/// Returns every service of the accessory named `accessory_name`, in wire order.
fn services_of(accessories: &Value, accessory_name: &str) -> Vec<Value> {
    let list = accessories
        .get("accessories")
        .and_then(Value::as_array)
        .expect("accessories array");
    for acc in list {
        let services = acc
            .get("services")
            .and_then(Value::as_array)
            .expect("services array");
        if accessory_named(services, accessory_name) {
            return services.clone();
        }
    }
    panic!("no accessory named {accessory_name} in {accessories}");
}

/// Returns the single service of `accessory_name` whose HAP type is `service_type`.
fn service_of(accessories: &Value, accessory_name: &str, service_type: &str) -> Value {
    let services = services_of(accessories, accessory_name);
    let matched: Vec<&Value> = services
        .iter()
        .filter(|svc| {
            type_matches(
                svc.get("type").and_then(Value::as_str).unwrap_or_default(),
                service_type,
            )
        })
        .collect();
    assert_eq!(
        matched.len(),
        1,
        "expected exactly one {service_type} service on {accessory_name}, found {}",
        matched.len()
    );
    matched[0].clone()
}

/// Returns `(aid, characteristic)` for `char_type` on the accessory named `accessory_name`.
fn find_char(accessories: &Value, accessory_name: &str, char_type: &str) -> Option<(u64, Value)> {
    let list = accessories.get("accessories")?.as_array()?;
    for acc in list {
        let aid = acc.get("aid")?.as_u64()?;
        let services = acc.get("services")?.as_array()?;
        if !accessory_named(services, accessory_name) {
            continue;
        }
        for svc in services {
            for ch in svc.get("characteristics")?.as_array()? {
                if type_matches(ch.get("type")?.as_str()?, char_type) {
                    return Some((aid, ch.clone()));
                }
            }
        }
    }
    None
}

fn find_char_iid(accessories: &Value, accessory_name: &str, char_type: &str) -> Option<(u64, u64)> {
    let (aid, ch) = find_char(accessories, accessory_name, char_type)?;
    Some((aid, ch.get("iid")?.as_u64()?))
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
    watchdog(full_pair_setup_pair_verify_pairings_and_encrypted_session_inner()).await;
}

async fn full_pair_setup_pair_verify_pairings_and_encrypted_session_inner() {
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
    // Pin BOTH halves of the accessory pairing Pair-Setup M6 returned: Pair-Verify fails closed
    // unless the accessory identifier and its LTPK are both pinned, so this second identity
    // still authenticates the real bridge instead of trusting whoever answers.
    second_id.accessory_ltpk = verified_client.identity().accessory_ltpk;
    second_id.accessory_id = verified_client.identity().accessory_id.clone();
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
    watchdog(accessories_put_request_and_live_event_1_0_push_notifications_inner()).await;
}

async fn accessories_put_request_and_live_event_1_0_push_notifications_inner() {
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

    // 4. PUT /characteristics emits correlated Wrath Request events and updates the Thing!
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
    assert_eq!(f64::from_bits(demo.lamp_brightness.load(Ordering::SeqCst)), 0.75);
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

    // 5. When Wrath emits a state Event, the bridge pushes an encrypted EVENT/1.0 notification!
    demo.emit_temperature(24.5);
    let temp_event = tokio::time::timeout(Duration::from_secs(2), client.recv_event())
        .await
        .expect("timed out waiting for temperature EVENT/1.0")
        .expect("decode temperature EVENT/1.0");
    assert_eq!(temp_event["characteristics"][0]["aid"], json!(temp_aid));
    assert_eq!(temp_event["characteristics"][0]["iid"], json!(temp_iid));
    assert_eq!(temp_event["characteristics"][0]["value"], json!(24.5));

    // Also test a state toggle originating from Wrath (e.g., physical wall switch).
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
    watchdog(grant_denial_returns_hap_insufficient_privileges_without_bypassing_core_inner()).await;
}

async fn grant_denial_returns_hap_insufficient_privileges_without_bypassing_core_inner() {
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

    // A lock is a Critical projection, so the write must arrive inside an open HAP Timed
    // Write; otherwise the bridge answers -70410 before wrath-core is ever consulted.
    const LOCK_PID: u64 = 0x10C4;
    let (prepare_status, prepare_body) = client.prepare_timed_write(5_000, LOCK_PID).await.unwrap();
    assert_eq!(prepare_status, 200, "PUT /prepare failed: {prepare_body:?}");

    // Attempting PUT /characteristics to unlock MUST fail with HTTP 207 + HAP status -70401!
    let (put_status, put_body) = client
        .put_characteristics(&json!({
            "characteristics": [
                { "aid": lock_aid, "iid": lock_target_iid, "value": 0, "pid": LOCK_PID }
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
    let dir = std::env::temp_dir().join(format!("wrath-homekit-test-{}", uuid::Uuid::now_v7()));
    let path = dir.join("pairings.json");

    let store1 = FilePairingStore::load_or_create(
        &path,
        Some("02:01:02:03:04:05".to_string()),
        "123-45-678",
    )
    .expect("create file store");
    let pubkey1 = store1.bridge_identity().verifying_key().to_bytes();
    store1
        .put_pairing(wrath_adapter_homekit::PairedController {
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
    watchdog(all_eight_schema_projections_multi_frame_encrypted_accessories_and_no_route_inner()).await;
}

async fn all_eight_schema_projections_multi_frame_encrypted_accessories_and_no_route_inner() {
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
    watchdog(removed_controller_cut_off_immediately_on_open_session_inner()).await;
}

async fn removed_controller_cut_off_immediately_on_open_session_inner() {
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
    // Pin the accessory identifier as well as its LTPK: Pair-Verify authenticates the peer only
    // when both are pinned.
    guest_id.accessory_ltpk = admin.identity().accessory_ltpk;
    guest_id.accessory_id = admin.identity().accessory_id.clone();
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
    // Pin the accessory identifier as well as its LTPK: Pair-Verify authenticates the peer only
    // when both are pinned.
    second_id.accessory_ltpk = admin.identity().accessory_ltpk;
    second_id.accessory_id = admin.identity().accessory_id.clone();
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
    watchdog(persisted_aids_survive_restart_with_changed_thing_set_inner()).await;
}

async fn persisted_aids_survive_restart_with_changed_thing_set_inner() {
    let dir = std::env::temp_dir().join(format!("wrath-homekit-aid-{}", uuid::Uuid::now_v7()));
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
    watchdog(removing_last_admin_clears_regular_pairings_and_unpairs_cleanly_inner()).await;
}

async fn removing_last_admin_clears_regular_pairings_and_unpairs_cleanly_inner() {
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
    // Pin the accessory identifier as well as its LTPK: Pair-Verify authenticates the peer only
    // when both are pinned.
    guest_id.accessory_ltpk = admin.identity().accessory_ltpk;
    guest_id.accessory_id = admin.identity().accessory_id.clone();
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
    watchdog(lan_dos_hardening_connection_cap_handshake_timeout_and_lease_ttl_inner()).await;
}

async fn lan_dos_hardening_connection_cap_handshake_timeout_and_lease_ttl_inner() {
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

    // Wait for Peer 1's lease to expire WITHOUT dropping Peer 1 first, proving TTL preemption
    // works even when the stalling TCP socket stays open.
    //
    // An M1 that never sends an M3 only earns a short provisional lease, and when that lease
    // ends the bridge arms a per-peer-IP M1 cooldown (5 s, doubling per strike) so an
    // unauthenticated peer cannot keep the global lease. Both peers are on loopback, so Peer 2's
    // retries are refused with `Busy` until that cooldown elapses: keep attempting Pair-Setup
    // until it succeeds, bounded well inside the 30 s test watchdog.
    let retry_until = Instant::now() + Duration::from_secs(20);
    let mut busy_refusals = 0usize;
    let mut preempted = false;
    while Instant::now() < retry_until {
        let mut peer2_retry = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"legit-peer"),
        ))
        .await
        .expect("Peer 2 retry connection");
        match bounded(peer2_retry.pair_setup(setup_code)).await {
            Ok(()) => {
                preempted = true;
                break;
            }
            Err(ClientError::PairingError(TlvErrorCode::Busy)) => {
                busy_refusals += 1;
            }
            Err(other) => {
                panic!("unexpected Pair-Setup failure while waiting out the M1 cooldown: {other:?}")
            }
        }
        drop(peer2_retry);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(
        preempted,
        "Peer 2 must preempt the expired Pair-Setup lease once the per-peer-IP M1 cooldown \
         elapses (Busy refusals before success: {busy_refusals})"
    );
    assert!(
        busy_refusals > 0,
        "attempts made while Peer 1's lease or its M1 cooldown is still live must be refused \
         with Busy"
    );

    drop(peer1);
    supervisor.shutdown_all();
}

// ---------------------------------------------------------------------------------------------
// Extended acceptance suite
//
// Everything below drives a REAL paired, ChaCha20-Poly1305 encrypted HAP-IP session against
// `HomeKitBridgeAdapter` running under `wrath_core::Supervisor`, over loopback TCP on an
// ephemeral port. Every network-touching await is bounded by `bounded` / `DEADLINE`.
// ---------------------------------------------------------------------------------------------

/// Registers every Wrath schema the built-in HAP projections observe or command.
///
/// When `critical_cover_request` is true, `cover.request@1` is registered with
/// [`SafetyClass::Critical`], so a garage-door command submitted through a non-pinned grant
/// downgrades to `Ask` and is refused while no policy adapter is active.
fn register_all_schemas(bus: &EventBus, critical_cover_request: bool) {
    let retained = [
        "availability@1",
        "switch@1",
        "brightness@1",
        "color@1",
        "color_temp@1",
        "temperature@1",
        "humidity@1",
        "motion@1",
        "occupancy@1",
        "contact@1",
        "lock@1",
        "thermostat@1",
        "cover@1",
        "blind@1",
        "fan@1",
        "outlet@1",
        "smoke@1",
        "co@1",
        "leak@1",
        "security_system@1",
        "battery@1",
    ];
    for name in retained {
        let _ = bus
            .schemas()
            .register(Schema::new(schema(name), json!({ "type": "object" })).with_retained(true));
    }

    let requests = [
        "switch.request@1",
        "brightness.request@1",
        "color.request@1",
        "color_temp.request@1",
        "lock.request@1",
        "thermostat.request@1",
        "cover.request@1",
        "blind.request@1",
        "fan.request@1",
        "outlet.request@1",
        "security_system.request@1",
        "adapter.error@1",
    ];
    for name in requests {
        let safety = if critical_cover_request && name == "cover.request@1" {
            SafetyClass::Critical
        } else {
            SafetyClass::Standard
        };
        let _ = bus
            .schemas()
            .register(Schema::new(schema(name), json!({ "type": "object" })).with_safety(safety));
    }
}

/// One Thing an owner adapter mounts on the bus.
struct ThingSpec {
    path: &'static str,
    emitted: &'static [&'static str],
    accepted: &'static [&'static str],
}

impl ThingSpec {
    const fn new(
        path: &'static str,
        emitted: &'static [&'static str],
        accepted: &'static [&'static str],
    ) -> Self {
        Self {
            path,
            emitted,
            accepted,
        }
    }
}

/// Maps a Wrath request schema + payload onto the state schema + payload the owner confirms.
fn state_response_for(request_schema: &str, payload: &Value) -> Option<(&'static str, Value)> {
    let state = match request_schema {
        "thermostat@1" => ("thermostat@1", payload.clone()),
        "switch.request@1" => ("switch@1", json!({ "on": payload.get("on") })),
        "brightness.request@1" => ("brightness@1", json!({ "level": payload.get("level") })),
        "color.request@1" => {
            if payload.get("hue").is_some() {
                ("color@1", json!({ "hue": payload.get("hue") }))
            } else {
                (
                    "color@1",
                    json!({ "saturation": payload.get("saturation") }),
                )
            }
        }
        "color_temp.request@1" => ("color_temp@1", json!({ "mireds": payload.get("mireds") })),
        // The `cover@1` contract's request is an `action`; the door reports its target.
        "cover.request@1" => (
            "cover@1",
            json!({ "target_state": match payload.get("action").and_then(Value::as_str) {
                Some("open") => "open",
                Some("close") => "closed",
                _ => return None,
            } }),
        ),
        "blind.request@1" => (
            "blind@1",
            json!({ "target_position": payload.get("target_position") }),
        ),
        "fan.request@1" => {
            if payload.get("on").is_some() {
                ("fan@1", json!({ "on": payload.get("on") }))
            } else {
                ("fan@1", json!({ "speed": payload.get("speed") }))
            }
        }
        "outlet.request@1" => ("outlet@1", json!({ "on": payload.get("on") })),
        "security_system.request@1" => (
            "security_system@1",
            json!({ "target_state": payload.get("target_state") }),
        ),
        _ => return None,
    };
    Some(state)
}

/// Owning Wrath adapter for the Things the extended suite bridges.
///
/// It registers each [`ThingSpec`] under its own `owned_prefix`, subscribes as an active
/// request handler, and answers every Request with the matching state `Response` — or, when
/// `answer_with_error` is set, with a correlated `adapter.error@1` Response.
struct HomeThingsAdapter {
    manifest: AdapterManifest,
    specs: Vec<ThingSpec>,
    things: Arc<parking_lot::RwLock<HashMap<String, ThingId>>>,
    last_responses: Arc<parking_lot::RwLock<HashMap<String, Value>>>,
    ctx_slot: Arc<parking_lot::RwLock<Option<AdapterContext>>>,
    requests_received: Arc<AtomicUsize>,
    answer_with_error: bool,
}

impl HomeThingsAdapter {
    fn new(specs: Vec<ThingSpec>, answer_with_error: bool) -> Self {
        let principal = PrincipalId::new("/adapters/home-things").unwrap();
        let owned_prefix = Path::new("/rooms").unwrap();
        let rooms_glob = PathGlob::new("/rooms/**").unwrap();

        let manifest = AdapterManifest {
            name: "home-things".to_string(),
            version: "0.1.0".to_string(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: Vec::new(),
            schemas_accepted: Vec::new(),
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
                    principal,
                    BusAction::Receive,
                    GrantTarget::PathGlob(rooms_glob),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };

        Self {
            manifest,
            specs,
            things: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            last_responses: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            ctx_slot: Arc::new(parking_lot::RwLock::new(None)),
            requests_received: Arc::new(AtomicUsize::new(0)),
            answer_with_error,
        }
    }

    fn principal(&self) -> PrincipalId {
        self.manifest.principal.clone()
    }

    fn thing_id(&self, path: &str) -> ThingId {
        *self
            .things
            .read()
            .get(path)
            .unwrap_or_else(|| panic!("thing {path} was never registered"))
    }

    fn last_response(&self, path: &str) -> Option<Value> {
        self.last_responses.read().get(path).cloned()
    }

    /// Emits a Wrath `Fact` on one of this adapter's Things.
    fn emit_fact(&self, path: &str, schema_name: &str, payload: Value) {
        let ctx = self.ctx_slot.read().clone().expect("owner adapter started");
        let tid = self.thing_id(path);
        ctx.emit(Event::fact(
            tid,
            Path::new(path).unwrap(),
            schema(schema_name),
            payload,
            ctx.principal().clone(),
            Origin::Adapter,
        ))
        .expect("emit fact");
    }

    fn build_response(&self, ctx: &AdapterContext, request: &Event) -> Event {
        let principal = ctx.principal().clone();
        if self.answer_with_error {
            return Event::response_to(
                request,
                schema("adapter.error@1"),
                json!({ "ok": false, "code": "hardware_failure" }),
                principal,
                Origin::Adapter,
            );
        }
        match state_response_for(request.schema.as_str(), &request.payload) {
            Some((state_schema, payload)) => Event::response_to(
                request,
                schema(state_schema),
                payload,
                principal,
                Origin::Adapter,
            ),
            None => Event::response_to(
                request,
                schema("adapter.error@1"),
                json!({ "ok": false, "code": "unsupported_schema" }),
                principal,
                Origin::Adapter,
            ),
        }
    }
}

#[async_trait]
impl Adapter for HomeThingsAdapter {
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
                GrantTarget::PathGlob(PathGlob::new("/rooms/**")?),
                SchemaPattern::Any,
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 128 },
        );

        for spec in &self.specs {
            let tid = ctx.register_thing(
                Path::new(spec.path)?,
                spec.emitted.iter().map(|name| schema(name)).collect(),
                spec.accepted.iter().map(|name| schema(name)).collect(),
            )?;
            self.things.write().insert(spec.path.to_string(), tid);
        }
        *self.ctx_slot.write() = Some(ctx.clone());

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
                        let response = self.build_response(&ctx, &ev);
                        self.last_responses
                            .write()
                            .insert(ev.path.to_string(), response.payload.clone());
                        let _ = ctx.emit(response);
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

/// Pins `thing_id` for `principals` with `ThingId`-targeted `Allow` grants.
///
/// A [`SafetyClass::Critical`] schema downgrades a non-pinned grant to `Ask` on a newly
/// mounted Thing, so an explicit pin is what lets a garage-door command through.
fn pin_thing(bus: &EventBus, thing_id: ThingId, principals: &[PrincipalId]) {
    for principal in principals {
        for action in [BusAction::Request, BusAction::Receive, BusAction::Emit] {
            bus.grants()
                .add_grant(Grant::new(
                    principal.clone(),
                    action,
                    GrantTarget::Thing(thing_id),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ))
                .expect("install Thing-pinned grant");
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Sends one plaintext HAP request during the pairing handshake and returns the response body.
async fn plain_post(stream: &mut TcpStream, target: &str, body: &[u8]) -> Vec<u8> {
    let wire = encode_hap_request("POST", target, Some(CONTENT_TYPE_TLV8), body);
    bounded(stream.write_all(&wire))
        .await
        .expect("write plaintext HAP request");
    bounded(stream.flush())
        .await
        .expect("flush plaintext HAP request");

    let mut buf = Vec::with_capacity(4096);
    loop {
        if let Some(msg) = try_parse_client_message(&mut buf).expect("parse plaintext response") {
            return msg.body;
        }
        let mut tmp = [0u8; 4096];
        let read = bounded(stream.read(&mut tmp))
            .await
            .expect("read plaintext HAP response");
        assert!(
            read > 0,
            "bridge closed the connection during the plaintext pairing handshake"
        );
        buf.extend_from_slice(&tmp[..read]);
    }
}

/// Raw HAP-IP controller session for the assertions `HapControllerClient` cannot make.
///
/// It owns its own [`HapFrameReader`]/[`HapFrameWriter`], so a test can read the per-direction
/// frame counters, inject a malformed raw frame, and prove that no single frame ever carries
/// the start line of a second message (HAP R2 Section 6.5.2 / 6.8).
struct RawHapSession {
    stream: TcpStream,
    reader: HapFrameReader,
    writer: HapFrameWriter,
    buf: Vec<u8>,
    queued_events: VecDeque<HapClientMessage>,
    frames_read: u64,
    frames_written: u64,
    interleave_violations: Vec<String>,
}

impl RawHapSession {
    /// Connects and runs Pair-Verify (M1..M4) for an already-paired controller identity.
    async fn pair_verify(addr: SocketAddr, identity: &ControllerIdentity) -> Self {
        let mut stream = bounded(TcpStream::connect(addr))
            .await
            .expect("connect to HAP-IP bridge");

        let client_sk = EphemeralSecret::random_from_rng(rand_core::OsRng);
        let client_pk = X25519PublicKey::from(&client_sk);

        let mut m1 = TlvList::new();
        m1.push_u8(TlvTag::STATE, 0x01)
            .push(TlvTag::PUBLIC_KEY, client_pk.as_bytes().to_vec());
        let m2 = plain_post(&mut stream, "/pair-verify", &m1.encode()).await;
        let tlv_m2 = TlvList::decode(&m2).expect("decode Pair-Verify M2");
        assert_eq!(tlv_m2.require_u8(TlvTag::STATE).expect("M2 state"), 0x02);
        assert!(tlv_m2.get_u8(TlvTag::ERROR).expect("M2 error").is_none());

        let acc_pk: [u8; 32] = tlv_m2
            .require(TlvTag::PUBLIC_KEY)
            .expect("M2 accessory key")
            .try_into()
            .expect("32-byte accessory Curve25519 key");
        let shared = client_sk.diffie_hellman(&X25519PublicKey::from(acc_pk));
        let shared_secret = SymmetricKey(*shared.as_bytes());
        let session_key = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("Pair-Verify session key");
        let plaintext_m2 = chacha20_decrypt(
            session_key.as_bytes(),
            &hap_label_nonce(b"PV-Msg02"),
            &[],
            tlv_m2.require(TlvTag::ENCRYPTED_DATA).expect("M2 data"),
        )
        .expect("decrypt Pair-Verify M2");
        let sub_m2 = TlvList::decode(&plaintext_m2).expect("decode M2 sub-TLV");
        assert!(
            !sub_m2
                .require(TlvTag::IDENTIFIER)
                .expect("M2 accessory identifier")
                .is_empty(),
            "accessory must identify itself in Pair-Verify M2"
        );

        let mut ctrl_info = Vec::with_capacity(32 + identity.id.len() + 32);
        ctrl_info.extend_from_slice(client_pk.as_bytes());
        ctrl_info.extend_from_slice(&identity.id);
        ctrl_info.extend_from_slice(&acc_pk);
        let ctrl_sig = identity.signing_key.sign(&ctrl_info);
        let mut sub_m3 = TlvList::new();
        sub_m3
            .push(TlvTag::IDENTIFIER, identity.id.clone())
            .push(TlvTag::SIGNATURE, ctrl_sig.to_bytes().to_vec());
        let encrypted_m3 = chacha20_encrypt(
            session_key.as_bytes(),
            &hap_label_nonce(b"PV-Msg03"),
            &[],
            &sub_m3.encode(),
        )
        .expect("encrypt Pair-Verify M3");
        let mut m3 = TlvList::new();
        m3.push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::ENCRYPTED_DATA, encrypted_m3);
        let m4 = plain_post(&mut stream, "/pair-verify", &m3.encode()).await;
        let tlv_m4 = TlvList::decode(&m4).expect("decode Pair-Verify M4");
        assert_eq!(tlv_m4.require_u8(TlvTag::STATE).expect("M4 state"), 0x04);
        assert!(tlv_m4.get_u8(TlvTag::ERROR).expect("M4 error").is_none());

        let read_key = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Control-Salt",
            b"Control-Read-Encryption-Key",
        )
        .expect("Control-Read-Encryption-Key");
        let write_key = hkdf_sha512_32(
            shared_secret.as_bytes(),
            b"Control-Salt",
            b"Control-Write-Encryption-Key",
        )
        .expect("Control-Write-Encryption-Key");

        Self {
            stream,
            reader: HapFrameReader::new(read_key),
            writer: HapFrameWriter::new(write_key),
            buf: Vec::with_capacity(4096),
            queued_events: VecDeque::new(),
            frames_read: 0,
            frames_written: 0,
            interleave_violations: Vec::new(),
        }
    }

    /// Reads and decrypts exactly one frame, recording any interleave violation.
    ///
    /// The bridge seals one whole outbound message at a time, so a frame may contain at most
    /// one message start line and only at the very beginning of the message being reassembled.
    async fn read_frame(&mut self) -> Option<Vec<u8>> {
        let frame = bounded(self.reader.read_frame(&mut self.stream))
            .await
            .expect("every frame on a paired session must decrypt");
        let frame = frame?;
        self.frames_read += 1;

        let pending = self.buf.len();
        let mut start_lines = 0usize;
        for token in [&b"HTTP/1.1"[..], &b"EVENT/1.0"[..]] {
            let mut offset = 0usize;
            while let Some(found) = find_subslice(&frame[offset..], token) {
                start_lines += 1;
                if pending != 0 || offset + found != 0 {
                    self.interleave_violations.push(format!(
                        "start line {:?} at frame offset {} with {} already-buffered bytes",
                        String::from_utf8_lossy(token),
                        offset + found,
                        pending
                    ));
                }
                offset += found + token.len();
            }
        }
        if start_lines > 1 {
            self.interleave_violations.push(format!(
                "one frame carried {start_lines} message start lines"
            ));
        }

        self.buf.extend_from_slice(&frame);
        Some(frame)
    }

    async fn read_message(&mut self) -> HapClientMessage {
        loop {
            if let Some(msg) =
                try_parse_client_message(&mut self.buf).expect("parse inbound HAP message")
            {
                return msg;
            }
            assert!(
                self.read_frame().await.is_some(),
                "bridge closed the connection while a message was still expected"
            );
        }
    }

    /// Writes an encrypted request without reading its response.
    async fn send_only(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) {
        let wire = encode_hap_request(method, target, content_type, body);
        let before = self.writer.counter();
        bounded(self.writer.write_encrypted(&mut self.stream, &wire))
            .await
            .expect("seal and write the encrypted request");
        self.frames_written += self.writer.counter() - before;
    }

    async fn request(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> HapClientMessage {
        self.send_only(method, target, content_type, body).await;
        loop {
            let msg = self.read_message().await;
            if msg.is_event() {
                self.queued_events.push_back(msg);
                continue;
            }
            return msg;
        }
    }

    async fn get_accessories(&mut self) -> (u16, Value) {
        let msg = self.request("GET", "/accessories", None, &[]).await;
        (
            msg.status,
            serde_json::from_slice(&msg.body).expect("accessories JSON"),
        )
    }

    async fn get_characteristics(&mut self, ids: &str) -> (u16, Value) {
        let msg = self
            .request("GET", &format!("/characteristics?id={ids}"), None, &[])
            .await;
        (
            msg.status,
            serde_json::from_slice(&msg.body).expect("characteristics JSON"),
        )
    }

    async fn put_characteristics(&mut self, payload: &Value) -> (u16, Option<Value>) {
        let body = serde_json::to_vec(payload).expect("serialize PUT body");
        let msg = self
            .request(
                "PUT",
                "/characteristics",
                Some(CONTENT_TYPE_HAP_JSON),
                &body,
            )
            .await;
        let parsed = if msg.body.is_empty() {
            None
        } else {
            Some(serde_json::from_slice(&msg.body).expect("PUT response JSON"))
        };
        (msg.status, parsed)
    }

    async fn subscribe(&mut self, aid: u64, iid: u64) {
        let (status, body) = self
            .put_characteristics(&json!({
                "characteristics": [{ "aid": aid, "iid": iid, "ev": true }]
            }))
            .await;
        assert_eq!(status, 204, "ev subscription failed: {body:?}");
    }

    async fn recv_event(&mut self) -> Value {
        if let Some(msg) = self.queued_events.pop_front() {
            return serde_json::from_slice(&msg.body).expect("queued EVENT/1.0 JSON");
        }
        let msg = self.read_message().await;
        assert!(
            msg.is_event(),
            "expected an EVENT/1.0 frame, got {} {}",
            msg.protocol,
            msg.status
        );
        serde_json::from_slice(&msg.body).expect("EVENT/1.0 JSON")
    }

    /// Bounded negative assertion: this connection must stay silent.
    async fn expect_no_event(&mut self) {
        assert!(
            self.queued_events.is_empty(),
            "unexpected queued EVENT/1.0 frames: {:?}",
            self.queued_events
        );
        let inbound = tokio::time::timeout(
            Duration::from_millis(300),
            self.reader.read_frame(&mut self.stream),
        )
        .await;
        if let Ok(frame) = inbound {
            panic!("connection received a frame it must never see: {frame:?}");
        }
    }

    /// Writes raw bytes straight onto the socket, bypassing the AEAD frame writer.
    async fn write_raw(&mut self, bytes: &[u8]) {
        bounded(self.stream.write_all(bytes))
            .await
            .expect("write raw bytes");
        bounded(self.stream.flush()).await.expect("flush raw bytes");
    }

    /// Asserts the bridge tore this session down (clean EOF before the next frame header).
    async fn expect_closed(&mut self) {
        let frame = bounded(self.reader.read_frame(&mut self.stream)).await;
        match frame {
            Ok(None) => {}
            other => panic!("expected the bridge to close the session, got {other:?}"),
        }
    }

    fn counters(&self) -> (u64, u64) {
        (self.reader.counter(), self.writer.counter())
    }
}

/// The Thing matrix covering every HAP service the bridge projects.
fn service_matrix() -> Vec<ThingSpec> {
    vec![
        ThingSpec::new("/rooms/garage/door", &["cover@1"], &["cover.request@1"]),
        ThingSpec::new("/rooms/hall/occupancy", &["occupancy@1"], &[]),
        ThingSpec::new(
            "/rooms/living/bulb",
            &["switch@1", "brightness@1", "color@1", "color_temp@1", "availability@1"],
            &[
                "switch.request@1",
                "brightness.request@1",
                "color.request@1",
                "color_temp.request@1",
            ],
        ),
        ThingSpec::new("/rooms/bedroom/blind", &["blind@1"], &["blind.request@1"]),
        ThingSpec::new("/rooms/patio/fan", &["fan@1"], &["fan.request@1"]),
        ThingSpec::new(
            "/rooms/kitchen/outlet",
            &["outlet@1"],
            &["outlet.request@1"],
        ),
        ThingSpec::new("/rooms/kitchen/smoke", &["smoke@1"], &[]),
        ThingSpec::new("/rooms/kitchen/co", &["co@1"], &[]),
        ThingSpec::new("/rooms/kitchen/leak", &["leak@1"], &[]),
        ThingSpec::new(
            "/rooms/entry/alarm",
            &["security_system@1"],
            &["security_system.request@1"],
        ),
        ThingSpec::new("/rooms/entry/sensor", &["contact@1", "battery@1"], &[]),
    ]
}

const PERMS_R_EV: &[&str] = &["pr", "ev"];
const PERMS_RW_EV: &[&str] = &["pr", "pw", "ev"];

/// Asserts the full canonical HAP UUID, format, perms and value of one characteristic.
fn assert_char(service: &Value, char_type: &str, format: &str, perms: &[&str], value: Value) {
    let chars = service["characteristics"]
        .as_array()
        .expect("service characteristics array");
    let ch = chars
        .iter()
        .find(|ch| {
            type_matches(
                ch.get("type").and_then(Value::as_str).unwrap_or_default(),
                char_type,
            )
        })
        .unwrap_or_else(|| {
            panic!(
                "characteristic {char_type} missing from service {}",
                service["type"]
            )
        });

    assert_eq!(
        ch["type"],
        json!(hap_uuid::full_uuid(char_type)),
        "characteristic {char_type} must be emitted as a full canonical HAP UUID"
    );
    assert_eq!(ch["format"], json!(format), "format of {char_type}");
    let mut got: Vec<String> = ch["perms"]
        .as_array()
        .expect("perms array")
        .iter()
        .map(|p| p.as_str().expect("perm string").to_string())
        .collect();
    let mut want: Vec<String> = perms.iter().map(|p| (*p).to_string()).collect();
    got.sort();
    want.sort();
    assert_eq!(got, want, "perms of {char_type}");
    assert_eq!(ch["value"], value, "value of {char_type}");
}

#[tokio::test]
async fn first_accessories_read_includes_retained_bulb_state_and_warm_default() {
    let bus = EventBus::new("homekit-test-bus-retained");
    register_all_schemas(&bus, false);
    let supervisor = Supervisor::new(bus);
    let bulbs = ["/rooms/hall/lamp", "/rooms/hall/desk", "/rooms/hall/spare"]
        .into_iter()
        .map(|path| {
            ThingSpec::new(
                path,
                &["switch@1", "color_temp@1"],
                &["switch.request@1", "color_temp.request@1"],
            )
        })
        .collect();
    let owner = Arc::new(HomeThingsAdapter::new(bulbs, false));
    supervisor.start_root_adapter(owner.clone()).unwrap();
    bounded(async {
        while owner.ctx_slot.read().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    owner.emit_fact("/rooms/hall/lamp", "switch@1", json!({ "on": true }));
    owner.emit_fact("/rooms/hall/lamp", "color_temp@1", json!({ "kelvin": 2700 }));
    // A distinct retained temperature proves the fallback cannot mask a lost fact.
    owner.emit_fact("/rooms/hall/desk", "color_temp@1", json!({ "kelvin": 5000 }));

    let setup_code = "246-80-135";
    let store = Arc::new(InMemoryPairingStore::new("02:5E:00:00:00:02", setup_code).unwrap());
    let addr = start_bridge(&supervisor, store, Arc::new(InMemoryAdvertiser::new())).await;
    let identity = ControllerIdentity::generate(b"controller-retained");
    let mut client = bounded(HapControllerClient::connect(addr, identity)).await.unwrap();
    bounded(client.pair_setup(setup_code)).await.unwrap();
    bounded(client.pair_verify()).await.unwrap();

    let (status, accessories) = bounded(client.get_accessories()).await.unwrap();
    assert_eq!(status, 200);
    let value = |name, kind| find_char(&accessories, name, kind).unwrap().1["value"].clone();
    assert_eq!(value("lamp", hap_uuid::ON), json!(true));
    assert_eq!(value("lamp", hap_uuid::COLOR_TEMPERATURE), json!(370));
    assert_eq!(value("desk", hap_uuid::COLOR_TEMPERATURE), json!(200));
    assert_eq!(value("spare", hap_uuid::COLOR_TEMPERATURE), json!(370));
    supervisor.shutdown_all();
}

#[tokio::test]
async fn every_new_hap_service_is_present_with_full_uuids_formats_perms_and_values() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-services");
        register_all_schemas(&bus, false);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let owner = Arc::new(HomeThingsAdapter::new(service_matrix(), false));
        supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start owner adapter");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let setup_code = "246-80-135";
        let store = Arc::new(InMemoryPairingStore::new("02:5E:00:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let addr = start_bridge(&supervisor, store, advertiser).await;

        let mut client = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"ios-services"),
        ))
        .await
        .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();

        let (status, accessories) = bounded(client.get_accessories()).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            accessories["accessories"].as_array().unwrap().len(),
            1 + service_matrix().len(),
            "bridge root plus one accessory per bridged Thing"
        );

        // Garage Door Opener (41) from cover@1.
        let garage = service_of(&accessories, "door", hap_uuid::GARAGE_DOOR_OPENER);
        assert_eq!(
            garage["type"],
            json!("00000041-0000-1000-8000-0026BB765291"),
            "services must be emitted as full canonical HAP UUIDs"
        );
        assert_char(
            &garage,
            hap_uuid::CURRENT_DOOR_STATE,
            "uint8",
            PERMS_R_EV,
            json!(4),
        );
        assert_char(
            &garage,
            hap_uuid::TARGET_DOOR_STATE,
            "uint8",
            PERMS_RW_EV,
            json!(1),
        );
        assert_char(
            &garage,
            hap_uuid::OBSTRUCTION_DETECTED,
            "bool",
            PERMS_R_EV,
            json!(false),
        );

        // Occupancy Sensor (86) from occupancy@1, distinct from Motion Sensor (85).
        let occupancy = service_of(&accessories, "occupancy", hap_uuid::OCCUPANCY_SENSOR);
        assert_char(
            &occupancy,
            hap_uuid::OCCUPANCY_DETECTED,
            "uint8",
            PERMS_R_EV,
            json!(0),
        );

        // One single Lightbulb (43) carrying On + Brightness + Hue + Saturation + ColorTemperature.
        let bulb = service_of(&accessories, "bulb", hap_uuid::LIGHTBULB);
        assert_eq!(
            bulb["characteristics"].as_array().unwrap().len(),
            5,
            "a colour bulb must project ONE Lightbulb service with all five characteristics"
        );
        assert_char(&bulb, hap_uuid::ON, "bool", PERMS_RW_EV, json!(false));
        assert_char(&bulb, hap_uuid::BRIGHTNESS, "int", PERMS_RW_EV, json!(0));
        assert_char(&bulb, hap_uuid::HUE, "float", PERMS_RW_EV, json!(0.0));
        assert_char(
            &bulb,
            hap_uuid::SATURATION,
            "float",
            PERMS_RW_EV,
            json!(0.0),
        );
        assert_char(
            &bulb,
            hap_uuid::COLOR_TEMPERATURE,
            "int",
            PERMS_RW_EV,
            json!(370),
        );

        // Window Covering (8C) from blind@1.
        let blind = service_of(&accessories, "blind", hap_uuid::WINDOW_COVERING);
        assert_char(
            &blind,
            hap_uuid::CURRENT_POSITION,
            "uint8",
            PERMS_R_EV,
            json!(0),
        );
        assert_char(
            &blind,
            hap_uuid::TARGET_POSITION,
            "uint8",
            PERMS_RW_EV,
            json!(0),
        );
        assert_char(
            &blind,
            hap_uuid::POSITION_STATE,
            "uint8",
            PERMS_R_EV,
            json!(2),
        );

        // Fan v2 (B7) from fan@1.
        let fan = service_of(&accessories, "fan", hap_uuid::FAN);
        assert_char(&fan, hap_uuid::ACTIVE, "uint8", PERMS_RW_EV, json!(0));
        assert_char(
            &fan,
            hap_uuid::ROTATION_SPEED,
            "float",
            PERMS_RW_EV,
            json!(0.0),
        );

        // Outlet (47) from outlet@1.
        let outlet = service_of(&accessories, "outlet", hap_uuid::OUTLET);
        assert_char(&outlet, hap_uuid::ON, "bool", PERMS_RW_EV, json!(false));
        assert_char(
            &outlet,
            hap_uuid::OUTLET_IN_USE,
            "bool",
            PERMS_R_EV,
            json!(false),
        );

        // Smoke (87), Carbon Monoxide (7F) and Leak (83) sensors.
        let smoke = service_of(&accessories, "smoke", hap_uuid::SMOKE_SENSOR);
        assert_char(
            &smoke,
            hap_uuid::SMOKE_DETECTED,
            "uint8",
            PERMS_R_EV,
            json!(0),
        );
        let co = service_of(&accessories, "co", hap_uuid::CARBON_MONOXIDE_SENSOR);
        assert_char(
            &co,
            hap_uuid::CARBON_MONOXIDE_DETECTED,
            "uint8",
            PERMS_R_EV,
            json!(0),
        );
        let leak = service_of(&accessories, "leak", hap_uuid::LEAK_SENSOR);
        assert_char(
            &leak,
            hap_uuid::LEAK_DETECTED,
            "uint8",
            PERMS_R_EV,
            json!(0),
        );

        // Security System (7E) from security_system@1.
        let alarm = service_of(&accessories, "alarm", hap_uuid::SECURITY_SYSTEM);
        assert_char(
            &alarm,
            hap_uuid::CURRENT_SECURITY_SYSTEM_STATE,
            "uint8",
            PERMS_R_EV,
            json!(3),
        );
        assert_char(
            &alarm,
            hap_uuid::TARGET_SECURITY_SYSTEM_STATE,
            "uint8",
            PERMS_RW_EV,
            json!(3),
        );

        // Battery (96) is read-only and MUST be the LAST service on its accessory so it can
        // never become the primary service (HAP R2 Section 2.3.2.3).
        let sensor_services = services_of(&accessories, "sensor");
        let sensor_types: Vec<String> = sensor_services
            .iter()
            .filter_map(|svc| norm_type(&svc["type"]))
            .collect();
        assert_eq!(
            sensor_types,
            vec![
                hap_uuid::ACCESSORY_INFORMATION.to_string(),
                hap_uuid::CONTACT_SENSOR.to_string(),
                hap_uuid::BATTERY_SERVICE.to_string(),
            ],
            "Battery must be emitted last on its accessory"
        );
        let battery = service_of(&accessories, "sensor", hap_uuid::BATTERY_SERVICE);
        assert_char(
            &battery,
            hap_uuid::BATTERY_LEVEL,
            "uint8",
            PERMS_R_EV,
            json!(100),
        );
        assert_char(
            &battery,
            hap_uuid::CHARGING_STATE,
            "uint8",
            PERMS_R_EV,
            json!(0),
        );
        assert_char(
            &battery,
            hap_uuid::STATUS_LOW_BATTERY,
            "uint8",
            PERMS_R_EV,
            json!(0),
        );

        supervisor.shutdown_all();
    })
    .await;
}

#[tokio::test]
async fn writable_new_services_round_trip_write_read_over_an_encrypted_session() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-writes");
        register_all_schemas(&bus, false);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let owner = Arc::new(HomeThingsAdapter::new(service_matrix(), false));
        supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start owner adapter");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let setup_code = "135-79-246";
        let store = Arc::new(InMemoryPairingStore::new("02:57:00:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let addr = start_bridge(&supervisor, store, advertiser).await;

        let mut client = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"ios-writes"),
        ))
        .await
        .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();

        let (status, accessories) = bounded(client.get_accessories()).await.unwrap();
        assert_eq!(status, 200);

        // Colour Lightbulb: On, Brightness, Hue, Saturation and ColorTemperature.
        let (bulb_aid, on_iid) = find_char_iid(&accessories, "bulb", hap_uuid::ON).unwrap();
        let (_, bright_iid) = find_char_iid(&accessories, "bulb", hap_uuid::BRIGHTNESS).unwrap();
        let (_, hue_iid) = find_char_iid(&accessories, "bulb", hap_uuid::HUE).unwrap();
        let (_, sat_iid) = find_char_iid(&accessories, "bulb", hap_uuid::SATURATION).unwrap();
        let (_, ct_iid) =
            find_char_iid(&accessories, "bulb", hap_uuid::COLOR_TEMPERATURE).unwrap();

        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": bulb_aid, "iid": on_iid, "value": true },
                { "aid": bulb_aid, "iid": bright_iid, "value": 75 },
                { "aid": bulb_aid, "iid": hue_iid, "value": 120.0 },
                { "aid": bulb_aid, "iid": sat_iid, "value": 55.0 },
                { "aid": bulb_aid, "iid": ct_iid, "value": 300 }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 204, "colour bulb write failed: {put_body:?}");
        assert_eq!(owner.requests_received.load(Ordering::SeqCst), 5);

        let (get_status, chars) = bounded(client.get_characteristics(&format!(
            "{bulb_aid}.{on_iid},{bulb_aid}.{bright_iid},{bulb_aid}.{hue_iid},{bulb_aid}.{sat_iid},{bulb_aid}.{ct_iid}"
        )))
        .await
        .unwrap();
        assert_eq!(get_status, 200);
        let values: Vec<Value> = chars["characteristics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["value"].clone())
            .collect();
        assert_eq!(
            values,
            vec![
                json!(true),
                json!(75),
                json!(120.0),
                json!(55.0),
                json!(300)
            ]
        );

        // An offline bulb keeps its identity but not a readable cached value.
        let (_, name_iid) = find_char_iid(&accessories, "bulb", hap_uuid::NAME).unwrap();
        let ids = format!("{bulb_aid}.{on_iid},{bulb_aid}.{name_iid}");
        for (status, expected) in [("down", 207), ("up", 200)] {
            owner.emit_fact("/rooms/living/bulb", "availability@1", json!({"status": status}));
            let chars = bounded(async {
                loop {
                    let (code, chars) = client.get_characteristics(&ids).await.unwrap();
                    if code == expected {
                        break chars;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await;
            let on = &chars["characteristics"][0];
            assert!(chars["characteristics"][1]["value"].is_string());
            if status == "down" {
                assert_eq!(on["status"], -70402);
                assert!(on.get("value").is_none());
            } else {
                assert_eq!(on["value"], true);
            }
        }

        // Window Covering target position.
        let (blind_aid, target_pos_iid) =
            find_char_iid(&accessories, "blind", hap_uuid::TARGET_POSITION).unwrap();
        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": blind_aid, "iid": target_pos_iid, "value": 60 }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 204, "blind write failed: {put_body:?}");
        let (_, chars) = bounded(client.get_characteristics(&format!(
            "{blind_aid}.{target_pos_iid}"
        )))
        .await
        .unwrap();
        assert_eq!(chars["characteristics"][0]["value"], json!(60));

        // Fan Active + RotationSpeed.
        let (fan_aid, active_iid) = find_char_iid(&accessories, "fan", hap_uuid::ACTIVE).unwrap();
        let (_, speed_iid) =
            find_char_iid(&accessories, "fan", hap_uuid::ROTATION_SPEED).unwrap();
        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": fan_aid, "iid": active_iid, "value": 1 },
                { "aid": fan_aid, "iid": speed_iid, "value": 40.0 }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 204, "fan write failed: {put_body:?}");
        let (_, chars) = bounded(
            client.get_characteristics(&format!("{fan_aid}.{active_iid},{fan_aid}.{speed_iid}")),
        )
        .await
        .unwrap();
        assert_eq!(chars["characteristics"][0]["value"], json!(1));
        assert_eq!(chars["characteristics"][1]["value"], json!(40.0));

        // Outlet On.
        let (outlet_aid, outlet_on_iid) =
            find_char_iid(&accessories, "outlet", hap_uuid::ON).unwrap();
        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": outlet_aid, "iid": outlet_on_iid, "value": true }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 204, "outlet write failed: {put_body:?}");
        let (_, chars) = bounded(client.get_characteristics(&format!(
            "{outlet_aid}.{outlet_on_iid}"
        )))
        .await
        .unwrap();
        assert_eq!(chars["characteristics"][0]["value"], json!(true));

        // Security System target state. A security system is Critical, so it needs a
        // HAP Timed Write before the write is dispatched, and Apple Home may only change it
        // through a grant pinned to that one device (otherwise the command asks first).
        pin_thing(
            &bus,
            owner.thing_id("/rooms/entry/alarm"),
            &[PrincipalId::new("/adapters/homekit").unwrap()],
        );
        let (alarm_aid, alarm_target_iid) = find_char_iid(
            &accessories,
            "alarm",
            hap_uuid::TARGET_SECURITY_SYSTEM_STATE,
        )
        .unwrap();
        const ALARM_PID: u64 = 0xA1A2;
        let (prepare_status, prepare_body) =
            bounded(client.prepare_timed_write(5_000, ALARM_PID)).await.unwrap();
        assert_eq!(prepare_status, 200, "PUT /prepare failed: {prepare_body:?}");
        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": alarm_aid, "iid": alarm_target_iid, "value": 1, "pid": ALARM_PID }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 204, "security system write failed: {put_body:?}");
        let (_, chars) = bounded(client.get_characteristics(&format!(
            "{alarm_aid}.{alarm_target_iid}"
        )))
        .await
        .unwrap();
        assert_eq!(chars["characteristics"][0]["value"], json!(1));

        // Every write became a Wrath Request the owner answered with a state Response.
        assert_eq!(
            owner.last_response("/rooms/living/bulb"),
            Some(json!({ "mireds": 300 })),
            "the owner must have answered the ColorTemperature request"
        );
        assert_eq!(
            owner.last_response("/rooms/entry/alarm"),
            Some(json!({ "target_state": "armed_away" }))
        );

        supervisor.shutdown_all();
    })
    .await;
}

#[tokio::test]
async fn critical_garage_door_write_is_refused_until_the_thing_is_pinned() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-garage");
        // `cover.request@1` is SafetyClass::Critical, so a command submitted through the
        // bridge's non-pinned `/rooms/**` grant downgrades to `Ask` on a newly mounted Thing.
        register_all_schemas(&bus, true);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let setup_code = "975-31-864";
        let store = Arc::new(InMemoryPairingStore::new("02:6A:00:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        // The bridge starts FIRST so its Request grant predates the garage Thing mount.
        let addr = start_bridge(&supervisor, store, advertiser).await;

        let owner = Arc::new(HomeThingsAdapter::new(
            vec![ThingSpec::new(
                "/rooms/garage/door",
                &["cover@1"],
                &["cover.request@1"],
            )],
            false,
        ));
        supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start garage owner adapter");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut client = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"ios-garage"),
        ))
        .await
        .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();

        let (status, accessories) = bounded(client.get_accessories()).await.unwrap();
        assert_eq!(status, 200);
        let (aid, target_iid) =
            find_char_iid(&accessories, "door", hap_uuid::TARGET_DOOR_STATE).unwrap();
        let (_, current_iid) =
            find_char_iid(&accessories, "door", hap_uuid::CURRENT_DOOR_STATE).unwrap();

        // A garage door is Critical: open a HAP Timed Write before writing to it.
        const DOOR_PID: u64 = 0xD00D;
        let (prepare_status, prepare_body) =
            bounded(client.prepare_timed_write(5_000, DOOR_PID)).await.unwrap();
        assert_eq!(prepare_status, 200, "PUT /prepare failed: {prepare_body:?}");

        // 1. Unpinned: the Critical command is refused before it ever reaches the owner.
        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": aid, "iid": target_iid, "value": 0, "pid": DOOR_PID }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 207);
        assert_eq!(
            put_body.expect("207 body")["characteristics"][0]["status"],
            json!(HapStatus::InsufficientPrivileges.as_i32())
        );
        assert_eq!(
            owner.requests_received.load(Ordering::SeqCst),
            0,
            "an unpinned Critical write must never reach the owning adapter"
        );
        let (_, chars) = bounded(client.get_characteristics(&format!("{aid}.{current_iid}")))
            .await
            .unwrap();
        assert_eq!(
            chars["characteristics"][0]["value"],
            json!(4),
            "a refused write must not fabricate a door state"
        );

        // 2. Pin the Thing for the bridge and its owner, then the same write succeeds.
        let homekit_principal = PrincipalId::new("/adapters/homekit").unwrap();
        pin_thing(
            &bus,
            owner.thing_id("/rooms/garage/door"),
            &[homekit_principal, owner.principal()],
        );

        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": aid, "iid": target_iid, "value": 0, "pid": DOOR_PID }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 204, "pinned garage write failed: {put_body:?}");
        assert_eq!(owner.requests_received.load(Ordering::SeqCst), 1);
        assert_eq!(
            owner.last_response("/rooms/garage/door"),
            Some(json!({ "target_state": "open" }))
        );

        let (_, chars) =
            bounded(client.get_characteristics(&format!("{aid}.{target_iid},{aid}.{current_iid}")))
                .await
                .unwrap();
        assert_eq!(chars["characteristics"][0]["value"], json!(0));
        assert_eq!(
            chars["characteristics"][1]["value"],
            json!(4),
            "the bridge must never fabricate a confirmed door state before the owner reports one"
        );

        // 3. Only the owner's own Fact moves CurrentDoorState.
        let (sub_status, _) = bounded(client.put_characteristics(&json!({
            "characteristics": [{ "aid": aid, "iid": current_iid, "ev": true }]
        })))
        .await
        .unwrap();
        assert_eq!(sub_status, 204);

        owner.emit_fact("/rooms/garage/door", "cover@1", json!({ "state": "open" }));
        let event = bounded(client.recv_event())
            .await
            .expect("decode garage door EVENT/1.0");
        assert_eq!(event["characteristics"][0]["aid"], json!(aid));
        assert_eq!(event["characteristics"][0]["iid"], json!(current_iid));
        assert_eq!(event["characteristics"][0]["value"], json!(0));

        let (_, chars) = bounded(client.get_characteristics(&format!("{aid}.{current_iid}")))
            .await
            .unwrap();
        assert_eq!(chars["characteristics"][0]["value"], json!(0));

        supervisor.shutdown_all();
    })
    .await;
}

#[tokio::test]
async fn owner_error_response_fails_the_hap_write_and_broadcasts_nothing() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-owner-error");
        register_all_schemas(&bus, false);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let owner = Arc::new(HomeThingsAdapter::new(
            vec![ThingSpec::new(
                "/rooms/living/lamp",
                &["switch@1"],
                &["switch.request@1"],
            )],
            true,
        ));
        supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start error-answering owner adapter");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let setup_code = "808-19-202";
        let store = Arc::new(InMemoryPairingStore::new("02:E0:00:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let addr = start_bridge(&supervisor, store, advertiser).await;

        let mut client = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"ios-owner-error"),
        ))
        .await
        .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();

        let (status, accessories) = bounded(client.get_accessories()).await.unwrap();
        assert_eq!(status, 200);
        let (aid, on_iid) = find_char_iid(&accessories, "lamp", hap_uuid::ON).unwrap();

        // Subscribe first, so any EVENT/1.0 the bridge might wrongly broadcast is observable.
        let (sub_status, _) = bounded(client.put_characteristics(&json!({
            "characteristics": [{ "aid": aid, "iid": on_iid, "ev": true }]
        })))
        .await
        .unwrap();
        assert_eq!(sub_status, 204);

        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [{ "aid": aid, "iid": on_iid, "value": true }]
        })))
        .await
        .unwrap();
        assert_eq!(
            put_status, 207,
            "an adapter.error@1 Response must not be reported as a successful HAP write"
        );
        assert_eq!(
            put_body.expect("207 body")["characteristics"][0]["status"],
            json!(HapStatus::ServiceCommunicationFailure.as_i32())
        );
        assert_eq!(owner.requests_received.load(Ordering::SeqCst), 1);
        assert_eq!(
            owner.last_response("/rooms/living/lamp"),
            Some(json!({ "ok": false, "code": "hardware_failure" }))
        );

        // Nothing changed.
        let (get_status, chars) = bounded(client.get_characteristics(&format!("{aid}.{on_iid}")))
            .await
            .unwrap();
        assert_eq!(get_status, 200);
        assert_eq!(chars["characteristics"][0]["value"], json!(false));

        // And no EVENT/1.0 was broadcast.
        match tokio::time::timeout(Duration::from_millis(300), client.recv_event()).await {
            Err(_) => {}
            Ok(other) => {
                panic!("an adapter.error@1 Response must broadcast no EVENT/1.0, got {other:?}")
            }
        }

        supervisor.shutdown_all();
    })
    .await;
}

#[tokio::test]
async fn four_concurrent_paired_controllers_stay_isolated_and_a_slow_fifth_does_not_delay_them() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-concurrency");
        register_all_schemas(&bus, false);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let specs = vec![
            ThingSpec::new("/rooms/ctl/lamp-a", &["switch@1"], &["switch.request@1"]),
            ThingSpec::new("/rooms/ctl/lamp-b", &["switch@1"], &["switch.request@1"]),
            ThingSpec::new("/rooms/ctl/lamp-c", &["switch@1"], &["switch.request@1"]),
            ThingSpec::new("/rooms/ctl/lamp-d", &["switch@1"], &["switch.request@1"]),
            ThingSpec::new("/rooms/ctl/shared", &["switch@1"], &["switch.request@1"]),
            ThingSpec::new("/rooms/ctl/slow", &["switch@1"], &["switch.request@1"]),
        ];
        let owner = Arc::new(HomeThingsAdapter::new(specs, false));
        supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start owner adapter");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let setup_code = "112-35-813";
        let store = Arc::new(InMemoryPairingStore::new("02:C0:00:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let addr = start_bridge(&supervisor, store, advertiser).await;

        // One admin pairs, then adds five more independent controller identities.
        let mut admin = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"ctl-admin"),
        ))
        .await
        .unwrap();
        bounded(admin.pair_setup(setup_code)).await.unwrap();
        bounded(admin.pair_verify()).await.unwrap();

        let mut ids = Vec::new();
        for seed in [
            b"ctl-one".as_slice(),
            b"ctl-two".as_slice(),
            b"ctl-three".as_slice(),
            b"ctl-four".as_slice(),
            b"ctl-slow".as_slice(),
        ] {
            let mut id = ControllerIdentity::generate(seed);
            id.accessory_ltpk = admin.identity().accessory_ltpk;
            bounded(admin.add_pairing(&id.id, &id.ltpk(), PairingPermissions::RegularUser))
                .await
                .unwrap();
            ids.push(id);
        }
        assert_eq!(ids.len(), 5);
        let pairings = bounded(admin.list_pairings()).await.unwrap();
        assert_eq!(pairings.len(), 6, "six distinct controller identities");

        let mut s1 = bounded(RawHapSession::pair_verify(addr, &ids[0])).await;
        let mut s2 = bounded(RawHapSession::pair_verify(addr, &ids[1])).await;
        let mut s3 = bounded(RawHapSession::pair_verify(addr, &ids[2])).await;
        let mut s4 = bounded(RawHapSession::pair_verify(addr, &ids[3])).await;

        // Phase 1: all four read the accessory database at the same time.
        let (r1, r2, r3, r4) = tokio::join!(
            s1.get_accessories(),
            s2.get_accessories(),
            s3.get_accessories(),
            s4.get_accessories(),
        );
        for (status, body) in [&r1, &r2, &r3, &r4] {
            assert_eq!(*status, 200);
            assert_eq!(body["accessories"].as_array().unwrap().len(), 7);
        }

        let accessories = &r1.1;
        let (aid_a, iid_a) = find_char_iid(accessories, "lamp-a", hap_uuid::ON).unwrap();
        let (aid_b, iid_b) = find_char_iid(accessories, "lamp-b", hap_uuid::ON).unwrap();
        let (aid_c, iid_c) = find_char_iid(accessories, "lamp-c", hap_uuid::ON).unwrap();
        let (aid_d, iid_d) = find_char_iid(accessories, "lamp-d", hap_uuid::ON).unwrap();
        let (aid_shared, iid_shared) = find_char_iid(accessories, "shared", hap_uuid::ON).unwrap();
        let (aid_slow, iid_slow) = find_char_iid(accessories, "slow", hap_uuid::ON).unwrap();

        // Phase 2: all four write to a DIFFERENT Thing at the same time.
        let write_a = json!({ "characteristics": [{ "aid": aid_a, "iid": iid_a, "value": true }] });
        let write_b = json!({ "characteristics": [{ "aid": aid_b, "iid": iid_b, "value": true }] });
        let write_c = json!({ "characteristics": [{ "aid": aid_c, "iid": iid_c, "value": true }] });
        let write_d = json!({ "characteristics": [{ "aid": aid_d, "iid": iid_d, "value": true }] });
        let (w1, w2, w3, w4) = tokio::join!(
            s1.put_characteristics(&write_a),
            s2.put_characteristics(&write_b),
            s3.put_characteristics(&write_c),
            s4.put_characteristics(&write_d),
        );
        for (status, body) in [&w1, &w2, &w3, &w4] {
            assert_eq!(*status, 204, "concurrent write failed: {body:?}");
        }
        assert_eq!(
            owner.last_response("/rooms/ctl/lamp-a"),
            Some(json!({ "on": true }))
        );
        assert_eq!(
            owner.last_response("/rooms/ctl/lamp-b"),
            Some(json!({ "on": true }))
        );
        assert_eq!(
            owner.last_response("/rooms/ctl/lamp-c"),
            Some(json!({ "on": true }))
        );
        assert_eq!(
            owner.last_response("/rooms/ctl/lamp-d"),
            Some(json!({ "on": true }))
        );

        // Phase 3: subscriptions. s1/s2 watch `shared` only; s3/s4 also watch `lamp-c`.
        s1.subscribe(aid_shared, iid_shared).await;
        s2.subscribe(aid_shared, iid_shared).await;
        s3.subscribe(aid_shared, iid_shared).await;
        s3.subscribe(aid_c, iid_c).await;
        s4.subscribe(aid_shared, iid_shared).await;
        s4.subscribe(aid_c, iid_c).await;

        // Phase 4: one bus Fact reaches all four controllers at the same time.
        owner.emit_fact("/rooms/ctl/shared", "switch@1", json!({ "on": true }));
        let (e1, e2, e3, e4) = tokio::join!(
            s1.recv_event(),
            s2.recv_event(),
            s3.recv_event(),
            s4.recv_event(),
        );
        for event in [&e1, &e2, &e3, &e4] {
            assert_eq!(event["characteristics"][0]["aid"], json!(aid_shared));
            assert_eq!(event["characteristics"][0]["iid"], json!(iid_shared));
            assert_eq!(event["characteristics"][0]["value"], json!(true));
        }

        // Phase 5: subscription filtering — nobody subscribed to `lamp-b`.
        owner.emit_fact("/rooms/ctl/lamp-b", "switch@1", json!({ "on": false }));
        s1.expect_no_event().await;
        s2.expect_no_event().await;
        s3.expect_no_event().await;
        s4.expect_no_event().await;

        // Phase 6: no self-echo — s3 writes `lamp-c`, s4 sees it, s3 must not.
        let (status, body) = s3
            .put_characteristics(
                &json!({ "characteristics": [{ "aid": aid_c, "iid": iid_c, "value": false }] }),
            )
            .await;
        assert_eq!(status, 204, "lamp-c write failed: {body:?}");
        let echo = s4.recv_event().await;
        assert_eq!(echo["characteristics"][0]["aid"], json!(aid_c));
        assert_eq!(echo["characteristics"][0]["iid"], json!(iid_c));
        assert_eq!(echo["characteristics"][0]["value"], json!(false));
        s3.expect_no_event().await;

        // Phase 7: a slow fifth controller that never reads must not delay the other four.
        let mut slow = bounded(RawHapSession::pair_verify(addr, &ids[4])).await;
        slow.subscribe(aid_slow, iid_slow).await;
        slow.send_only("GET", "/accessories", None, &[]).await;
        for index in 0..80u32 {
            owner.emit_fact(
                "/rooms/ctl/slow",
                "switch@1",
                json!({ "on": index.is_multiple_of(2) }),
            );
        }
        owner.emit_fact("/rooms/ctl/shared", "switch@1", json!({ "on": false }));
        let (e1, e2, e3, e4) = tokio::join!(
            s1.recv_event(),
            s2.recv_event(),
            s3.recv_event(),
            s4.recv_event(),
        );
        for event in [&e1, &e2, &e3, &e4] {
            assert_eq!(event["characteristics"][0]["aid"], json!(aid_shared));
            assert_eq!(event["characteristics"][0]["value"], json!(false));
        }

        // Phase 8: per-connection frame counters and frame/message isolation.
        // Give s1 one extra request so the four read counters cannot coincide by accident.
        assert_eq!(s1.get_accessories().await.0, 200);

        let sessions = [&s1, &s2, &s3, &s4];
        for (index, session) in sessions.iter().enumerate() {
            let (read_counter, write_counter) = session.counters();
            assert_eq!(
                read_counter, session.frames_read,
                "session {index}: read frame counter must advance exactly once per decrypted frame"
            );
            assert_eq!(
                write_counter, session.frames_written,
                "session {index}: write frame counter must advance exactly once per sealed frame"
            );
            assert!(
                session.interleave_violations.is_empty(),
                "session {index} saw an HTTP response and an EVENT/1.0 frame interleave: {:?}",
                session.interleave_violations
            );
            assert!(
                session.queued_events.is_empty(),
                "session {index} has undelivered EVENT/1.0 frames: {:?}",
                session.queued_events
            );
        }
        let read_counters: Vec<u64> = sessions.iter().map(|s| s.counters().0).collect();
        assert!(
            read_counters.windows(2).any(|pair| pair[0] != pair[1]),
            "per-connection frame counters must advance independently, got {read_counters:?}"
        );

        supervisor.shutdown_all();
    })
    .await;
}

#[tokio::test]
async fn live_mdns_sf_and_config_number_transitions_through_the_real_bridge() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-mdns");
        register_all_schemas(&bus, false);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let setup_code = "333-44-555";
        let store = Arc::new(InMemoryPairingStore::new("02:3D:00:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let addr = start_bridge(&supervisor, store, advertiser.clone()).await;

        // sf=1 at boot (unpaired, discoverable), c#=1.
        let boot = advertiser.latest().expect("boot advertisement published");
        assert_eq!(boot.status_flags, 1);
        assert_eq!(boot.config_number, 1);
        assert_eq!(boot.port, addr.port());
        assert_eq!(advertiser.txt_transitions(), vec![(1, 1)]);

        let admin_id = ControllerIdentity::generate(b"mdns-admin");
        let mut client = bounded(HapControllerClient::connect(addr, admin_id.clone()))
            .await
            .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();

        // sf=0 immediately after the first pairing, and c# must not move.
        assert_eq!(advertiser.latest().unwrap().status_flags, 0);
        assert_eq!(advertiser.txt_transitions(), vec![(1, 1), (0, 1)]);

        // No redundant advertisement when nothing changed.
        let publishes_before = advertiser.publish_count();
        assert_eq!(bounded(client.get_accessories()).await.unwrap().0, 200);
        assert_eq!(bounded(client.get_accessories()).await.unwrap().0, 200);
        assert_eq!(
            advertiser.publish_count(),
            publishes_before,
            "re-reading an unchanged accessory database must not republish the mDNS record"
        );

        // Adding a bridged accessory bumps c#.
        let lamp_path = Path::new("/rooms/hall/lamp").unwrap();
        bus.paths()
            .register(
                lamp_path.clone(),
                vec![schema("switch@1")],
                vec![schema("switch.request@1")],
            )
            .unwrap();
        assert_eq!(bounded(client.get_accessories()).await.unwrap().0, 200);
        let after_add = advertiser.latest().unwrap();
        assert!(after_add.config_number > 1);
        assert_eq!(after_add.status_flags, 0);

        // Removing it bumps c# again.
        bus.paths().unmount(&lamp_path).unwrap();
        assert_eq!(bounded(client.get_accessories()).await.unwrap().0, 200);
        let after_remove = advertiser.latest().unwrap();
        assert!(after_remove.config_number > after_add.config_number);
        assert_eq!(after_remove.status_flags, 0);

        // Removing the last pairing flips sf back to 1.
        bounded(client.remove_pairing(&admin_id.id)).await.unwrap();
        assert_eq!(advertiser.latest().unwrap().status_flags, 1);
        assert_eq!(
            advertiser.txt_transitions(),
            vec![(1, 1), (0, 1), (0, 2), (0, 3), (1, 3)],
            "exact live sf/c# transition sequence"
        );

        supervisor.shutdown_all();
    })
    .await;
}

#[tokio::test]
async fn request_bounds_answer_hap_status_and_a_zero_length_frame_closes_the_session() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-bounds");
        register_all_schemas(&bus, false);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let setup_code = "864-20-975";
        let store = Arc::new(InMemoryPairingStore::new("02:B0:00:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let addr = start_bridge(&supervisor, store, advertiser).await;

        let identity = ControllerIdentity::generate(b"ctl-bounds");
        let mut pairing_client = bounded(HapControllerClient::connect(addr, identity.clone()))
            .await
            .unwrap();
        bounded(pairing_client.pair_setup(setup_code))
            .await
            .unwrap();
        drop(pairing_client);

        // Reconnect on a fresh socket and pair-verify on a raw session so malformed frames
        // can be injected.
        let mut session = bounded(RawHapSession::pair_verify(addr, &identity)).await;
        assert_eq!(session.get_accessories().await.0, 200);

        let invalid = HapStatus::InvalidValueInRequest.as_i32();

        // 1. Over-long `id` query (> MAX_ID_QUERY_BYTES = 4096).
        let long_id = "1.1,".repeat(2000);
        let msg = session
            .request("GET", &format!("/characteristics?id={long_id}"), None, &[])
            .await;
        assert_eq!(msg.status, 400);
        let body: Value = serde_json::from_slice(&msg.body).expect("400 body JSON");
        assert_eq!(body["status"], json!(invalid));
        assert_eq!(
            session.get_accessories().await.0,
            200,
            "an over-long id query must leave the session usable"
        );

        // 2. Too many ids (> MAX_GET_CHARACTERISTICS_IDS = 256).
        let many_ids: Vec<String> = (0..300).map(|iid| format!("1.{iid}")).collect();
        let msg = session
            .request(
                "GET",
                &format!("/characteristics?id={}", many_ids.join(",")),
                None,
                &[],
            )
            .await;
        assert_eq!(msg.status, 400);
        assert_eq!(
            session.get_accessories().await.0,
            200,
            "too many ids must leave the session usable"
        );

        // 3. Over-sized PUT body (> MAX_CHARACTERISTICS_BODY_BYTES = 32 KiB).
        let big_body = vec![b'x'; 40 * 1024];
        let msg = session
            .request(
                "PUT",
                "/characteristics",
                Some(CONTENT_TYPE_HAP_JSON),
                &big_body,
            )
            .await;
        assert_eq!(msg.status, 400);
        assert_eq!(
            session.get_accessories().await.0,
            200,
            "an over-sized body must leave the session usable"
        );

        // 4. Too many PUT items (> MAX_PUT_CHARACTERISTICS_ITEMS = 256).
        let items: Vec<Value> = (0..300)
            .map(|iid| json!({ "aid": 1, "iid": iid, "value": true }))
            .collect();
        let (status, _) = session
            .put_characteristics(&json!({ "characteristics": items }))
            .await;
        assert_eq!(status, 400);
        assert_eq!(
            session.get_accessories().await.0,
            200,
            "too many PUT items must leave the session usable"
        );

        // 5. A zero-length encrypted frame fails the session closed (HAP R2 Section 6.5.2).
        let (status, body) = session.get_characteristics("1.3").await;
        assert_eq!(status, 200, "a valid read must still work: {body}");
        assert_eq!(body["characteristics"][0]["value"], json!("Wrath"));

        session.write_raw(&[0u8, 0u8]).await;
        session.expect_closed().await;

        supervisor.shutdown_all();
    })
    .await;
}

#[tokio::test]
async fn setup_payload_uri_round_trips_and_matches_the_mdns_setup_hash() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-setup");
        register_all_schemas(&bus, false);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let setup_code = "031-45-154";
        let store = Arc::new(InMemoryPairingStore::new("02:5E:70:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let config = HomeKitBridgeConfig {
            bridge_name: "Wrath Setup Bridge".to_string(),
            setup_id: Some("TOTM".to_string()),
            ..HomeKitBridgeConfig::default()
        };
        let addr =
            start_bridge_with_config(&supervisor, config, store.clone(), advertiser.clone()).await;

        // The bridge's own device id and setup id, exactly as it advertises them.
        let identity = store.bridge_identity();
        let numeric_code = parse_setup_code(&store.setup_code()).expect("store setup code parses");
        assert_eq!(numeric_code, 3_145_154);

        let payload = SetupPayload::bridge(numeric_code, "TOTM").expect("bridge setup payload");
        let uri = payload.encode_uri().expect("encode X-HM:// URI");
        assert_eq!(uri, "X-HM://0023ISYWYTOTM");
        assert_eq!(uri.len(), 20);
        assert!(uri.starts_with("X-HM://"));

        let decoded = decode_uri(&uri).expect("decode X-HM:// URI");
        assert_eq!(decoded, payload, "the setup URI must round-trip");
        assert_eq!(decoded.encode_uri().expect("re-encode"), uri);
        assert_eq!(decoded.setup_code, numeric_code);
        assert_eq!(decoded.setup_id, "TOTM");
        assert_eq!(
            format_setup_code(decoded.setup_code).expect("format setup code"),
            setup_code,
            "the URI must carry the bridge's real setup code"
        );

        // The setup hash of (setup id, device id) must equal the advertised mDNS `sh` TXT value.
        let advertisement = advertiser.latest().expect("boot advertisement published");
        assert_eq!(advertisement.device_id, identity.pairing_id);
        let txt = advertisement.txt_records();
        assert_eq!(
            txt.get("id").map(String::as_str),
            Some(identity.pairing_id.as_str())
        );
        assert_eq!(txt.get("ci").map(String::as_str), Some("2"));
        assert_eq!(
            txt.get("sh").map(String::as_str),
            Some(setup_hash("TOTM", &identity.pairing_id).as_str()),
            "mDNS sh must equal SHA-512(setup_id || device_id)[..4] in Base64"
        );

        // End to end: the setup code carried by the URI really pairs this bridge.
        let mut client = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"ios-setup"),
        ))
        .await
        .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();
        assert_eq!(bounded(client.get_accessories()).await.unwrap().0, 200);

        supervisor.shutdown_all();
    })
    .await;
}

/// A garage door that was already on the hub when Apple Home was turned on is still protected:
/// Apple Home never moves it by itself (docs/apple-home.md). Only a request grant pinned to that
/// one door lets the write through, and the hub never gives Apple Home one (it pins an `Ask`).
#[tokio::test]
async fn critical_write_to_a_device_older_than_the_bridge_is_refused() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-older-garage");
        register_all_schemas(&bus, true);
        let supervisor = Supervisor::new(Arc::clone(&bus));

        // The garage door mounts FIRST, so the bridge's path-glob grant is newer than it.
        let owner = Arc::new(HomeThingsAdapter::new(
            vec![ThingSpec::new(
                "/rooms/garage/door",
                &["cover@1"],
                &["cover.request@1"],
            )],
            false,
        ));
        supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start garage owner adapter");
        tokio::time::sleep(Duration::from_millis(30)).await;
        // The owner hears requests for its own door (in the hub, its own grants do this).
        pin_thing(&bus, owner.thing_id("/rooms/garage/door"), &[owner.principal()]);

        let setup_code = "975-31-864";
        let store = Arc::new(InMemoryPairingStore::new("02:6A:00:00:00:02", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let addr = start_bridge(&supervisor, store, advertiser).await;

        let mut client = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"ios-older-garage"),
        ))
        .await
        .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();

        let (status, accessories) = bounded(client.get_accessories()).await.unwrap();
        assert_eq!(status, 200);
        let (aid, target_iid) =
            find_char_iid(&accessories, "door", hap_uuid::TARGET_DOOR_STATE).unwrap();

        const DOOR_PID: u64 = 0xD00E;
        let (prepare_status, _) =
            bounded(client.prepare_timed_write(5_000, DOOR_PID)).await.unwrap();
        assert_eq!(prepare_status, 200);
        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": aid, "iid": target_iid, "value": 0, "pid": DOOR_PID }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 207, "the write must be refused: {put_body:?}");
        assert_eq!(
            put_body.expect("207 body")["characteristics"][0]["status"],
            json!(HapStatus::InsufficientPrivileges.as_i32())
        );
        assert_eq!(
            owner.requests_received.load(Ordering::SeqCst),
            0,
            "Apple Home must not move a garage door by itself, however old the device is"
        );

        // The documented exception still works: a grant pinned to the door lets it through.
        let homekit_principal = PrincipalId::new("/adapters/homekit").unwrap();
        bus.grants()
            .add_grant(Grant::new(
                homekit_principal,
                BusAction::Request,
                GrantTarget::Thing(owner.thing_id("/rooms/garage/door")),
                SchemaPattern::Exact(SchemaName::parse("cover.request@1").unwrap()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("pin the door for Apple Home");
        let (prepare_status, _) =
            bounded(client.prepare_timed_write(5_000, DOOR_PID + 1)).await.unwrap();
        assert_eq!(prepare_status, 200);
        let (put_status, put_body) = bounded(client.put_characteristics(&json!({
            "characteristics": [
                { "aid": aid, "iid": target_iid, "value": 0, "pid": DOOR_PID + 1 }
            ]
        })))
        .await
        .unwrap();
        assert_eq!(put_status, 204, "pinned write failed: {put_body:?}");
        assert_eq!(owner.requests_received.load(Ordering::SeqCst), 1);

        supervisor.shutdown_all();
    })
    .await;
}

/// Apple Home shows the name the device has in Wrath, not its path, and renaming it in Wrath
/// changes the name Apple Home reads and bumps `c#` (HAP R2 Section 6.4) without re-pairing.
#[tokio::test]
async fn apple_home_shows_the_wrath_name_and_a_rename_bumps_the_configuration_number() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-names");
        register_all_schemas(&bus, false);
        let _ = bus
            .schemas()
            .register(Schema::new(schema("name@1"), json!({ "type": "object" })).with_retained(true));
        let supervisor = Supervisor::new(Arc::clone(&bus));

        let owner = Arc::new(HomeThingsAdapter::new(
            vec![ThingSpec::new(
                "/rooms/porch/porch-light",
                &["switch@1", "name@1"],
                &["switch.request@1"],
            )],
            false,
        ));
        supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start owner adapter");
        tokio::time::sleep(Duration::from_millis(30)).await;
        owner.emit_fact("/rooms/porch/porch-light", "name@1", json!({ "name": "Porch light" }));

        let setup_code = "246-80-135";
        let store = Arc::new(InMemoryPairingStore::new("02:4E:00:00:00:01", setup_code).unwrap());
        let advertiser = Arc::new(InMemoryAdvertiser::new());
        let addr = start_bridge(&supervisor, store, advertiser.clone()).await;

        let mut client = bounded(HapControllerClient::connect(
            addr,
            ControllerIdentity::generate(b"ios-names"),
        ))
        .await
        .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();

        let (_, accessories) = bounded(client.get_accessories()).await.unwrap();
        let (aid, name) = find_char(&accessories, "Porch light", hap_uuid::NAME)
            .expect("the accessory carries the device's own name");
        assert_eq!(name["value"], json!("Porch light"));
        let (_, model) = find_char(&accessories, "Porch light", hap_uuid::MODEL).unwrap();
        assert_eq!(model["value"], json!("Switch"));
        let before = advertiser.latest().expect("advertised").config_number;

        // Renamed in Wrath: the bridge rebuilds its accessories and bumps c#.
        owner.emit_fact("/rooms/porch/porch-light", "name@1", json!({ "name": "Front porch" }));
        let deadline = Instant::now() + Duration::from_secs(5);
        while advertiser.latest().map(|ad| ad.config_number) == Some(before) {
            assert!(Instant::now() < deadline, "c# never moved after a rename");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (_, accessories) = bounded(client.get_accessories()).await.unwrap();
        let (renamed_aid, _) = find_char(&accessories, "Front porch", hap_uuid::NAME)
            .expect("Apple Home reads the new name");
        assert_eq!(renamed_aid, aid, "a rename keeps the accessory");

        supervisor.shutdown_all();
    })
    .await;
}

/// A change made from the hub side (a routine, the app, the device's own buttons) moves what
/// Apple Home shows as the target too, for every kind that has one: a device that reports only
/// where it is now must not leave Apple Home waiting for it to reach an old target.
#[tokio::test]
async fn a_change_made_from_the_hub_side_moves_the_target_apple_home_shows() {
    watchdog(async {
        let bus = EventBus::new("homekit-test-bus-hub-side-targets");
        register_all_schemas(&bus, false);
        let supervisor = Supervisor::new(Arc::clone(&bus));
        let owner = Arc::new(HomeThingsAdapter::new(
            vec![
                ThingSpec::new("/rooms/entry/alarm", &["security_system@1"], &["security_system.request@1"]),
                ThingSpec::new("/rooms/garage/door", &["cover@1"], &["cover.request@1"]),
                ThingSpec::new("/rooms/bedroom/blind", &["blind@1"], &["blind.request@1"]),
                ThingSpec::new("/rooms/hall/lock", &["lock@1"], &["lock.request@1"]),
                ThingSpec::new("/rooms/living/thermostat", &["thermostat@1"], &["thermostat@1"]),
            ],
            false,
        ));
        supervisor
            .start_root_adapter(Arc::clone(&owner) as Arc<dyn Adapter>)
            .expect("start owner adapter");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let setup_code = "246-81-357";
        let store = Arc::new(InMemoryPairingStore::new("02:57:00:00:00:07", setup_code).unwrap());
        let addr = start_bridge(&supervisor, store, Arc::new(InMemoryAdvertiser::new())).await;
        let mut client = bounded(HapControllerClient::connect(addr, ControllerIdentity::generate(b"ios-hub-side")))
            .await
            .unwrap();
        bounded(client.pair_setup(setup_code)).await.unwrap();
        bounded(client.pair_verify()).await.unwrap();
        let (status, accessories) = bounded(client.get_accessories()).await.unwrap();
        assert_eq!(status, 200);

        // (accessory, path, schema, what the device reports, current type, target type,
        //  current then target as Apple Home must show them)
        let cases = [
            (
                "alarm",
                "/rooms/entry/alarm",
                "security_system@1",
                json!({ "state": "armed_away" }),
                hap_uuid::CURRENT_SECURITY_SYSTEM_STATE,
                hap_uuid::TARGET_SECURITY_SYSTEM_STATE,
                (json!(1), json!(1)),
            ),
            (
                "door",
                "/rooms/garage/door",
                "cover@1",
                json!({ "state": "open", "position": 1.0 }),
                hap_uuid::CURRENT_DOOR_STATE,
                hap_uuid::TARGET_DOOR_STATE,
                (json!(0), json!(0)),
            ),
            (
                "blind",
                "/rooms/bedroom/blind",
                "blind@1",
                json!({ "position": 0.4, "state": "stopped" }),
                hap_uuid::CURRENT_POSITION,
                hap_uuid::TARGET_POSITION,
                (json!(40), json!(40)),
            ),
            (
                "lock",
                "/rooms/hall/lock",
                "lock@1",
                json!({ "locked": false, "current_state": 0 }),
                hap_uuid::LOCK_CURRENT_STATE,
                hap_uuid::LOCK_TARGET_STATE,
                (json!(0), json!(0)),
            ),
            (
                "thermostat",
                "/rooms/living/thermostat",
                "thermostat@1",
                json!({ "mode": "heat", "current_mode": 1, "current_temp": 19.5, "target_temp": 21.0 }),
                hap_uuid::CURRENT_HEATING_COOLING_STATE,
                hap_uuid::TARGET_HEATING_COOLING_STATE,
                (json!(1), json!(1)),
            ),
        ];
        for (name, path, schema_name, reported, current_type, target_type, (current, target)) in cases {
            let (aid, current_iid) = find_char_iid(&accessories, name, current_type)
                .unwrap_or_else(|| panic!("{name}: no current characteristic"));
            let (_, target_iid) = find_char_iid(&accessories, name, target_type)
                .unwrap_or_else(|| panic!("{name}: no target characteristic"));
            let (sub, _) = bounded(client.put_characteristics(&json!({
                "characteristics": [ { "aid": aid, "iid": current_iid, "ev": true } ]
            })))
            .await
            .unwrap();
            assert_eq!(sub, 204, "{name}");

            owner.emit_fact(path, schema_name, reported.clone());
            // One report is applied whole before it is told: once the current state has
            // arrived, the target reads as that same report left it.
            let event = bounded(client.recv_event()).await.expect("an EVENT/1.0");
            assert_eq!(event["characteristics"][0]["iid"], json!(current_iid), "{name}: {event}");
            let (_, read) = bounded(client.get_characteristics(&format!("{aid}.{current_iid},{aid}.{target_iid}")))
                .await
                .unwrap();
            assert_eq!(read["characteristics"][0]["value"], current, "{name} current after {reported}: {read}");
            assert_eq!(read["characteristics"][1]["value"], target, "{name} target after {reported}: {read}");

            let (unsub, _) = bounded(client.put_characteristics(&json!({
                "characteristics": [ { "aid": aid, "iid": current_iid, "ev": false } ]
            })))
            .await
            .unwrap();
            assert_eq!(unsub, 204, "{name}");
        }

        let path = "/rooms/living/thermostat";
        let thermostat = |kind| find_char_iid(&accessories, "thermostat", kind).unwrap();
        let (aid, current) = thermostat(hap_uuid::CURRENT_TEMPERATURE);
        let (_, target) = thermostat(hap_uuid::TARGET_TEMPERATURE);
        let (_, mode) = thermostat(hap_uuid::TARGET_HEATING_COOLING_STATE);
        let (sub, _) = bounded(client.put_characteristics(&json!({
            "characteristics": [{"aid": aid, "iid": current, "ev": true}]
        }))).await.unwrap();
        assert_eq!(sub, 204);
        owner.emit_fact(path, "thermostat@1", json!({
            "current_celsius": 20.5, "target_celsius": 22.0, "mode": "heat"
        }));
        bounded(client.recv_event()).await.unwrap();
        let ids = format!("{aid}.{current},{aid}.{target},{aid}.{mode}");
        let (status, read) = bounded(client.get_characteristics(&ids)).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(read["characteristics"][0]["value"], 20.5);
        assert_eq!(read["characteristics"][1]["value"], 22.0);
        assert_eq!(read["characteristics"][2]["value"], 1);

        for (iid, value, payload) in [
            (target, json!(23.5), json!({"target_celsius": 23.5})),
            (mode, json!(2), json!({"mode": "cool"})),
        ] {
            let (status, body) = bounded(client.put_characteristics(&json!({
                "characteristics": [{"aid": aid, "iid": iid, "value": value}]
            }))).await.unwrap();
            assert_eq!(status, 204, "{body:?}");
            assert_eq!(owner.last_response(path), Some(payload));
        }

        supervisor.shutdown_all();
    })
    .await;
}
