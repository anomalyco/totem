//! End-to-end loopback UDP tests for the native Matter 1.4 controller shell
//! (`NativeMatterAdapter` + `VaultFabricStore` + `totem-matter` sans-IO core).
//!
//! Drives a real `SimulatedNode` over a real `127.0.0.1:0` `tokio::net::UdpSocket`:
//! PASE -> Commissioning (Attestation, CSR, NOC) -> CASE -> Wildcard Subscribe ->
//! OnOff + Critical DoorLock (mandatory TimedInvoke, never optimistic) ->
//! Multi-admin OpenCommissioningWindow -> Restart from VaultStore & CASE Sigma2Resume ->
//! RemoveFabric, plus fail-closed non-local IP rejection and tampered attestation tests.
//!
//! No real wall-clock reads appear anywhere in this test suite.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rand_core::{TryCryptoRng, TryRng};
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use totem_adapter_matter::native::project::assert_critical_safety_preserved;
use totem_adapter_matter::native::vault_fabric::{matter_radio_kind, VaultFabricStore};
use totem_adapter_matter::{
    lock, FixedUnixClock, NativeMatterAdapter, NativeMatterConfig, NativeMatterError,
};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{
    Adapter, BusAction, EventKind, Path, PrincipalId, SafetyClass, SchemaPattern,
};
use totem_adapter_sdk::TestHarness;
use totem_adapter_vault::{BackupKdfParams, BackupScope, VaultStore};
use totem_matter::attest::{AttestationError, PaaTrustStore};
use totem_matter::clock::{Instant as MatterInstant, UnixTime};
use totem_matter::clusters::administrator_commissioning::CommissioningTimeout;
use totem_matter::clusters::{
    basic_information, bridged_device_basic_information, color_control, door_lock, level_control,
    on_off, temperature_measurement, window_covering,
};
use totem_matter::controller::ControllerError;
use totem_matter::ids::{ProductId, VendorId};
use totem_matter::im::{AttributeId, ClusterId, ConcreteAttributePath, EndpointId};
use totem_matter::onboarding::{Discriminator, ManualPairingCode, OnboardingPayload, Passcode};
use totem_matter::sim::{SimCluster, SimConfig, SimEndpoint, SimInvocation, SimulatedNode};
use totem_matter::tlv::TlvValue;

/// Fixed calendar timestamp (2026-12-07T00:00:00Z). Never reads wall clock.
const FIXED_UNIX_SECS: u64 = 1_796_601_600;
const PASSCODE: u32 = 2020_2021;
const DISCRIMINATOR: u16 = 3840;
const WAIT: Duration = Duration::from_secs(5);

const EP_LIGHT: EndpointId = EndpointId::new(1);
const EP_LOCK: EndpointId = EndpointId::new(2);
const EP_COVER: EndpointId = EndpointId::new(3);
const EP_BRIDGED_SENSOR: EndpointId = EndpointId::new(4);

fn fixed_unix() -> UnixTime {
    UnixTime::from_unix_seconds(FIXED_UNIX_SECS)
}

fn fixed_clock() -> Arc<FixedUnixClock> {
    Arc::new(FixedUnixClock::new(fixed_unix()))
}

/// Deterministic test PRNG (xorshift64*, never for production).
struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_word(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

impl TryRng for DetRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.next_word() >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_word())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for DetRng {}

fn sim_cluster(id: ClusterId, attributes: Vec<(u32, TlvValue)>) -> SimCluster {
    SimCluster {
        id,
        attributes: attributes
            .into_iter()
            .map(|(a, v)| (AttributeId::new(a), v))
            .collect(),
    }
}

fn default_sim_config() -> SimConfig {
    let u = TlvValue::UInt;
    SimConfig {
        passcode: Passcode::new(PASSCODE).unwrap(),
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        now: fixed_unix(),
        endpoints: vec![
            SimEndpoint {
                id: EP_LIGHT,
                device_types: vec![0x010D],
                clusters: vec![
                    sim_cluster(on_off::ID, vec![(0x0000, TlvValue::Bool(false))]),
                    sim_cluster(level_control::ID, vec![(0x0000, u(127))]),
                    sim_cluster(
                        color_control::ID,
                        vec![
                            (0x0000, u(0)),
                            (0x0001, u(0)),
                            (0x0007, u(370)),
                            (0x0008, u(2)),
                        ],
                    ),
                ],
            },
            SimEndpoint {
                id: EP_LOCK,
                device_types: vec![0x000A],
                clusters: vec![sim_cluster(door_lock::ID, vec![(0x0000, u(1))])],
            },
            SimEndpoint {
                id: EP_COVER,
                device_types: vec![0x0202],
                clusters: vec![sim_cluster(
                    window_covering::ID,
                    vec![(0x000A, u(0)), (0x000E, u(0))],
                )],
            },
            SimEndpoint {
                id: EP_BRIDGED_SENSOR,
                device_types: vec![0x0302, 0x0013],
                clusters: vec![
                    sim_cluster(
                        bridged_device_basic_information::ID,
                        vec![
                            (0x0005, TlvValue::Utf8("Porch Sensor".to_string())),
                            (0x0011, TlvValue::Bool(true)),
                        ],
                    ),
                    sim_cluster(
                        temperature_measurement::ID,
                        vec![(0x0000, TlvValue::Int(2150))],
                    ),
                ],
            },
        ],
    }
}

fn manual_payload(passcode: u32, discriminator: u16) -> OnboardingPayload {
    OnboardingPayload::Manual(ManualPairingCode {
        discriminator: Discriminator::new(discriminator).unwrap().short(),
        passcode: Passcode::new(passcode).unwrap(),
        vendor_product: None,
    })
}

/// Real loopback UDP wrapper around [`SimulatedNode`] bound on `127.0.0.1:0`.
struct UdpSimNode {
    addr: SocketAddr,
    paa_der: Vec<u8>,
    inner: Arc<Mutex<SimulatedNode>>,
    reports_paused: Arc<AtomicBool>,
    wake: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl UdpSimNode {
    async fn spawn(seed: u64, mut node: SimulatedNode) -> Self {
        let paa_der = node.paa_der().to_vec();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        // Ensure deterministic origin without reading wall clock.
        let origin = tokio::time::Instant::now();
        let _ = &mut node;
        let inner = Arc::new(Mutex::new(node));
        let reports_paused = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Notify::new());

        let task_inner = Arc::clone(&inner);
        let task_paused = Arc::clone(&reports_paused);
        let task_wake = Arc::clone(&wake);

        let task = tokio::spawn(async move {
            let mut rng = DetRng::new(seed ^ 0xA5A5_5A5A);
            let mut buf = vec![0u8; 4096];
            let mut last_peer: Option<SocketAddr> = None;

            loop {
                let next_sleep = {
                    let guard = task_inner.lock();
                    if task_paused.load(Ordering::Relaxed) {
                        Duration::from_millis(25)
                    } else {
                        let now_ms =
                            u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                        match guard.next_deadline() {
                            Some(at) => {
                                Duration::from_millis(at.as_millis().saturating_sub(now_ms))
                            }
                            None => Duration::from_millis(50),
                        }
                    }
                };

                tokio::select! {
                    recv = socket.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv else {
                            break;
                        };
                        last_peer = Some(peer);
                        let now = MatterInstant::from_millis(
                            u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX),
                        );
                        let replies = {
                            let mut guard = task_inner.lock();
                            let mut out = guard.receive(now, &buf[..len], &mut rng);
                            if !task_paused.load(Ordering::Relaxed)
                                && guard.next_deadline() == Some(MatterInstant::ZERO)
                            {
                                out.extend(guard.tick(now, &mut rng));
                            }
                            out
                        };
                        for pkt in replies {
                            let _ = socket.send_to(&pkt, peer).await;
                        }
                    }
                    () = tokio::time::sleep(next_sleep) => {
                        if task_paused.load(Ordering::Relaxed) {
                            continue;
                        }
                        if let Some(peer) = last_peer {
                            let now = MatterInstant::from_millis(
                                u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX),
                            );
                            let out = {
                                let mut guard = task_inner.lock();
                                guard.tick(now, &mut rng)
                            };
                            for pkt in out {
                                let _ = socket.send_to(&pkt, peer).await;
                            }
                        }
                    }
                    () = task_wake.notified() => {
                        if task_paused.load(Ordering::Relaxed) {
                            continue;
                        }
                        if let Some(peer) = last_peer {
                            let now = MatterInstant::from_millis(
                                u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX),
                            );
                            let out = {
                                let mut guard = task_inner.lock();
                                guard.tick(now, &mut rng)
                            };
                            for pkt in out {
                                let _ = socket.send_to(&pkt, peer).await;
                            }
                        }
                    }
                }
            }
        });

        Self {
            addr,
            paa_der,
            inner,
            reports_paused,
            wake,
            task,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn trust_store(&self) -> PaaTrustStore {
        let mut store = PaaTrustStore::new();
        store.add_der(&self.paa_der).unwrap();
        store
    }

    fn pause_reports(&self, paused: bool) {
        self.reports_paused.store(paused, Ordering::Relaxed);
        if !paused {
            self.wake.notify_one();
        }
    }

    fn invocations(&self) -> Vec<SimInvocation> {
        self.inner.lock().invocations().to_vec()
    }

    fn resumptions(&self) -> usize {
        self.inner.lock().resumptions()
    }

    fn is_commissioned(&self) -> bool {
        self.inner.lock().is_commissioned()
    }

    fn fail_safe_armed(&self) -> bool {
        self.inner.lock().fail_safe_armed()
    }

    fn window_open(&self) -> bool {
        self.inner.lock().window_open()
    }

    fn reboot(&self) {
        self.inner.lock().reboot();
    }

    fn set_attribute(&self, path: ConcreteAttributePath, value: TlvValue) {
        self.inner.lock().set_attribute(path, value);
        self.wake.notify_one();
    }
}

impl Drop for UdpSimNode {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn wait_for_path(harness: &TestHarness, path: &str) {
    let target = Path::new(path).unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while harness.bus().paths().resolve(&target).is_none() {
        if tokio::time::Instant::now() >= deadline {
            panic!("path '{path}' was not mounted within {WAIT:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_subscribed(adapter: &NativeMatterAdapter, node: totem_matter::ids::NodeId) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !adapter.is_subscribed(node) {
        if tokio::time::Instant::now() >= deadline {
            panic!("node {node} did not subscribe within {WAIT:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn pin_critical_lock_grants(harness: &TestHarness, adapter_principal: &PrincipalId, path: &str) {
    harness
        .pin_adapter_critical_thing(adapter_principal, path, lock())
        .unwrap();
    harness
        .pin_path(
            &PrincipalId::root(),
            BusAction::Request,
            path,
            SchemaPattern::Exact(lock()),
        )
        .unwrap();
}

#[tokio::test]
async fn commission_toggle_critical_lock_restart_and_case_resumption_over_real_udp() {
    assert!(assert_critical_safety_preserved());

    let mut rng = DetRng::new(7);
    let sim_node = SimulatedNode::new(default_sim_config(), &mut rng).unwrap();
    let sim = UdpSimNode::spawn(7, sim_node).await;

    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", sim.trust_store())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(4))
        .with_commission_timeout(Duration::from_secs(8));

    let harness = TestHarness::new();
    let adapter = NativeMatterAdapter::new(config.clone(), Arc::clone(&vault)).unwrap();
    let adapter_principal = adapter.principal();
    let _handle1 = harness.mount_app(adapter.app()).await.unwrap();
    assert!(adapter.local_addr().is_some());

    // Commission over real loopback UDP (dual-stack socket -> 127.0.0.1:<sim_port>).
    let node_id = adapter
        .commission(manual_payload(PASSCODE, DISCRIMINATOR), sim.addr())
        .await
        .expect("PASE -> Attestation -> CSR -> NOC -> CASE -> CommissioningComplete");
    assert!(sim.is_commissioned());
    assert!(!sim.fail_safe_armed());
    wait_for_subscribed(&adapter, node_id).await;

    // Verify VaultStore persisted the 5 fabric entries + 1 node record as RadioKey(matter),
    // and that a RadioKeysOnly encrypted backup preserves all 6 entries.
    let vault_meta = vault.list_metadata(Some(&adapter_principal)).unwrap();
    assert_eq!(vault_meta.len(), 6);
    for meta in &vault_meta {
        assert_eq!(meta.kind, matter_radio_kind());
        assert!(meta.allowed_hosts.is_empty());
    }
    let backup = vault
        .export_encrypted_backup_with_params(
            b"e2e-backup-pass",
            BackupScope::RadioKeysOnly,
            BackupKdfParams {
                memory_kib: 1024,
                iterations: 1,
                parallelism: 1,
            },
        )
        .unwrap();
    let backup_target = Arc::new(VaultStore::in_memory());
    let import_report = backup_target
        .import_encrypted_backup(&backup, b"e2e-backup-pass")
        .unwrap();
    assert_eq!(import_report.radio_keys_imported, 6);
    let restored_fabric_store = VaultFabricStore::new(backup_target, adapter_principal.clone());
    assert!(restored_fabric_store.load_fabric().unwrap().is_some());
    assert_eq!(restored_fabric_store.load_nodes().unwrap().len(), 1);

    let light_path = config.endpoint_path(node_id, EP_LIGHT);
    let lock_path = config.endpoint_path(node_id, EP_LOCK);
    let cover_path = config.endpoint_path(node_id, EP_COVER);
    let sensor_path = config.endpoint_path(node_id, EP_BRIDGED_SENSOR);

    // Priming reports mount all endpoints and deliver initial Facts.
    let initial_switch = harness
        .next_fact_matching(&light_path, schemas::switch(), WAIT)
        .await
        .unwrap();
    assert_eq!(initial_switch.payload, json!({ "on": false }));

    // Verify EP_LIGHT's immutable ThingRecord in totem-core contains all four light traits
    // (switch@1, brightness@1, color_temp@1, color@1) rather than only the first-arriving cluster.
    let light_thing_id = harness
        .bus()
        .paths()
        .resolve(&Path::new(&light_path).unwrap())
        .expect("EP_LIGHT must be mounted in totem-core");
    let light_record = harness
        .bus()
        .paths()
        .get(light_thing_id)
        .expect("EP_LIGHT ThingRecord must exist");
    for expected in [
        schemas::switch(),
        schemas::brightness(),
        schemas::color_temp(),
        schemas::color(),
    ] {
        assert!(
            light_record.schemas_emitted.contains(&expected),
            "EP_LIGHT ThingRecord missing emitted schema {expected}: {:?}",
            light_record.schemas_emitted
        );
        assert!(
            light_record.schemas_accepted.contains(&expected),
            "EP_LIGHT ThingRecord missing accepted schema {expected}: {:?}",
            light_record.schemas_accepted
        );
    }
    assert!(light_record
        .schemas_emitted
        .contains(&schemas::availability()));

    let initial_temp = harness
        .next_fact_matching(&sensor_path, schemas::temperature(), WAIT)
        .await
        .unwrap();
    assert_eq!(initial_temp.payload["celsius"], 21.5);
    assert!(
        adapter
            .handle()
            .endpoint_projection(node_id, EP_BRIDGED_SENSOR)
            .unwrap()
            .bridged
    );

    // Toggle OnOff through Totem bus Request -> authoritative subscription Fact.
    let on_resp = harness
        .request(&light_path, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(on_resp.schema, schemas::switch());
    assert_eq!(on_resp.payload, json!({ "on": true }));

    let on_fact = harness
        .next_fact_matching(&light_path, schemas::switch(), WAIT)
        .await
        .unwrap();
    assert_eq!(on_fact.payload, json!({ "on": true }));

    // Verify Critical DoorLock & WindowCovering safety descriptors and isolation.
    wait_for_path(&harness, &lock_path).await;
    wait_for_path(&harness, &cover_path).await;
    assert_eq!(
        harness
            .bus()
            .schemas()
            .get(&schemas::lock())
            .unwrap()
            .safety,
        SafetyClass::Critical
    );
    assert_eq!(
        harness
            .bus()
            .schemas()
            .get(&schemas::cover())
            .unwrap()
            .safety,
        SafetyClass::Critical
    );
    let lock_proj = adapter
        .handle()
        .endpoint_projection(node_id, EP_LOCK)
        .unwrap();
    assert_eq!(lock_proj.accepted, vec![schemas::lock()]);

    // Standard switch@1 Request on the Critical DoorLock endpoint must fail closed.
    let bypass = harness
        .request(&lock_path, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(bypass.schema, schemas::adapter_error());

    // Pin Critical lock@1 grants and test mandatory TimedInvoke + zero optimistic Facts.
    pin_critical_lock_grants(&harness, &adapter_principal, &lock_path);
    harness.drain_events();

    // Contradictory lock payload rejected before touching UDP.
    let bad_lock = harness
        .request(
            &lock_path,
            lock(),
            json!({ "locked": false, "state": "locked" }),
        )
        .await
        .unwrap();
    assert_eq!(bad_lock.schema, schemas::adapter_error());
    assert_eq!(bad_lock.payload["code"], "contradictory_lock_state");
    assert!(sim
        .invocations()
        .iter()
        .all(|i| i.path.cluster != door_lock::ID));

    // UnlockDoor: must travel as TimedInvoke and emit Fact only from subscription report.
    let unlock_resp = harness
        .request(&lock_path, lock(), json!({ "locked": false }))
        .await
        .unwrap();
    assert_eq!(unlock_resp.schema, lock());
    assert_eq!(unlock_resp.payload["locked"], false);

    let lock_invocations: Vec<_> = sim
        .invocations()
        .into_iter()
        .filter(|i| i.path.cluster == door_lock::ID)
        .collect();
    assert_eq!(lock_invocations.len(), 1);
    assert!(
        lock_invocations[0].timed,
        "DoorLock UnlockDoor MUST be sent as a Matter TimedInvoke"
    );

    let unlock_fact = loop {
        let ev = harness
            .next_event_matching(&lock_path, lock(), WAIT)
            .await
            .unwrap();
        if ev.kind == EventKind::Fact {
            assert_ne!(
                ev.causality.caused_by, unlock_resp.causality.caused_by,
                "Critical lock must never emit an optimistic Fact caused by the Request"
            );
            break ev;
        }
    };
    assert_eq!(unlock_fact.payload["locked"], false);
    assert_eq!(unlock_fact.payload["state"], "unlocked");

    // Pause subscription reports from the simulated node and send LockDoor:
    // proves definitively that NO optimistic lock@1 Fact is emitted on invoke success.
    harness.drain_events();
    sim.pause_reports(true);
    let lock_resp = harness
        .request(&lock_path, lock(), json!({ "locked": true }))
        .await
        .unwrap();
    assert_eq!(lock_resp.schema, lock());
    assert_eq!(lock_resp.payload["locked"], true);

    let premature = harness
        .next_fact_matching(&lock_path, lock(), Duration::from_millis(150))
        .await;
    assert!(
        premature.is_err(),
        "Critical lock@1 must NEVER emit an optimistic Fact before device report arrives"
    );

    // Unpause reports -> real Matter ReportData arrives and emits authoritative locked Fact.
    sim.pause_reports(false);
    let locked_fact = harness
        .next_fact_matching(&lock_path, lock(), WAIT)
        .await
        .unwrap();
    assert_eq!(locked_fact.payload["locked"], true);
    assert_eq!(locked_fact.payload["state"], "locked");

    // Open a multi-admin commissioning window (always timed).
    let window = adapter
        .open_commissioning_window(node_id, CommissioningTimeout::new(180).unwrap())
        .await
        .unwrap();
    assert!(sim.window_open());
    let reparsed = ManualPairingCode::parse(&window.manual_code.digits()).unwrap();
    assert_eq!(reparsed.passcode, window.manual_code.passcode);
    assert_eq!(reparsed.discriminator, window.discriminator.short());
    assert!(sim
        .invocations()
        .iter()
        .any(|i| i.path.cluster.get() == 0x003C && i.timed));

    // ---- Restart from the same VaultStore & reconnect via CASE Sigma2Resume ----
    harness.shutdown();
    drop(adapter);
    drop(harness);

    // Power-cycle the simulated node: sessions/subscriptions lost, fabric & resumption kept.
    sim.reboot();
    let resumptions_before = sim.resumptions();

    let harness2 = TestHarness::new();
    let adapter2 = NativeMatterAdapter::new(config.clone(), Arc::clone(&vault)).unwrap();
    let _handle2 = harness2.mount_app(adapter2.app()).await.unwrap();

    // Wait for CASE resumption + wildcard resubscription to finish automatically.
    wait_for_subscribed(&adapter2, node_id).await;
    assert_eq!(
        sim.resumptions(),
        resumptions_before + 1,
        "restarted adapter must reconnect via CASE Sigma2Resume"
    );
    assert!(adapter2.is_reachable(node_id));

    // Priming report on the resumed session delivers the persisted OnOff = true state.
    let resumed_switch = harness2
        .next_fact_matching(&light_path, schemas::switch(), WAIT)
        .await
        .unwrap();
    assert_eq!(resumed_switch.payload, json!({ "on": true }));

    // Toggle light off over the resumed CASE session.
    let off_resp = harness2
        .request(&light_path, schemas::switch(), json!({ "on": false }))
        .await
        .unwrap();
    assert_eq!(off_resp.payload, json!({ "on": false }));
    let off_fact = harness2
        .next_fact_matching(&light_path, schemas::switch(), WAIT)
        .await
        .unwrap();
    assert_eq!(off_fact.payload, json!({ "on": false }));

    // Remove fabric from node and verify vault cleanup.
    adapter2.remove_node(node_id).await.unwrap();
    assert!(!sim.is_commissioned());
    let store_after = VaultFabricStore::new(Arc::clone(&vault), adapter2.principal());
    assert!(store_after.load_nodes().unwrap().is_empty());

    harness2.shutdown();
}

#[tokio::test]
async fn non_local_peer_addresses_are_rejected_fail_closed() {
    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", PaaTrustStore::new())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock());
    let harness = TestHarness::new();
    let adapter = NativeMatterAdapter::new(config, vault).unwrap();
    let _handle = harness.mount_app(adapter.app()).await.unwrap();

    let forbidden = [
        "8.8.8.8:5540",
        "1.1.1.1:5540",
        "169.254.169.254:5540",
        "[2001:4860:4860::8888]:5540",
        "[fd00:ec2::254]:5540",
        "[::ffff:8.8.8.8]:5540",
        "127.0.0.1:0",
    ];
    for raw in forbidden {
        let addr: SocketAddr = raw.parse().unwrap();
        let err = adapter
            .commission(manual_payload(PASSCODE, DISCRIMINATOR), addr)
            .await
            .unwrap_err();
        assert!(
            matches!(err, NativeMatterError::NonLocalAddress(_)),
            "expected NonLocalAddress for {raw}, got {err:?}"
        );
    }

    harness.shutdown();
}

#[tokio::test]
async fn tampered_attestation_fails_closed_over_real_udp() {
    // Case A: Untrusted PAA (empty trust store) fails closed and rolls back fail-safe.
    let mut rng = DetRng::new(29);
    let untrusted_sim = UdpSimNode::spawn(
        29,
        SimulatedNode::new(default_sim_config(), &mut rng).unwrap(),
    )
    .await;

    let vault_a = Arc::new(VaultStore::in_memory());
    let config_a = NativeMatterConfig::new("/matter", PaaTrustStore::new())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_commission_timeout(Duration::from_secs(6));
    let harness_a = TestHarness::new();
    let adapter_a = NativeMatterAdapter::new(config_a, Arc::clone(&vault_a)).unwrap();
    let _handle_a = harness_a.mount_app(adapter_a.app()).await.unwrap();

    let err_a = adapter_a
        .commission(
            manual_payload(PASSCODE, DISCRIMINATOR),
            untrusted_sim.addr(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_a,
            NativeMatterError::Controller(ControllerError::Attestation(
                AttestationError::UntrustedPaa
            ))
        ),
        "expected UntrustedPaa, got {err_a:?}"
    );
    assert!(!untrusted_sim.fail_safe_armed());
    assert!(!untrusted_sim.is_commissioned());
    assert!(VaultFabricStore::new(vault_a, adapter_a.principal())
        .load_nodes()
        .unwrap()
        .is_empty());
    harness_a.shutdown();

    // Case B: Trusted PAA, but BasicInformation ProductId disagrees with DAC (tampered identity).
    let mut tampered_node = SimulatedNode::new(default_sim_config(), &mut rng).unwrap();
    tampered_node.set_attribute(
        ConcreteAttributePath {
            endpoint: EndpointId::new(0),
            cluster: basic_information::ID,
            attribute: basic_information::PRODUCT_ID,
        },
        TlvValue::UInt(0x9999),
    );
    let tampered_sim = UdpSimNode::spawn(31, tampered_node).await;

    let vault_b = Arc::new(VaultStore::in_memory());
    let config_b = NativeMatterConfig::new("/matter", tampered_sim.trust_store())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_commission_timeout(Duration::from_secs(6));
    let harness_b = TestHarness::new();
    let adapter_b = NativeMatterAdapter::new(config_b, Arc::clone(&vault_b)).unwrap();
    let _handle_b = harness_b.mount_app(adapter_b.app()).await.unwrap();

    let err_b = adapter_b
        .commission(manual_payload(PASSCODE, DISCRIMINATOR), tampered_sim.addr())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_b,
            NativeMatterError::Controller(ControllerError::Attestation(
                AttestationError::ReportedProductIdMismatch {
                    dac: 0x8000,
                    reported: 0x9999,
                }
            ))
        ),
        "expected ReportedProductIdMismatch, got {err_b:?}"
    );
    assert!(!tampered_sim.fail_safe_armed());
    assert!(!tampered_sim.is_commissioned());
    assert!(VaultFabricStore::new(vault_b, adapter_b.principal())
        .load_nodes()
        .unwrap()
        .is_empty());
    harness_b.shutdown();
}

#[tokio::test]
async fn mounts_directly_via_totem_core_adapter_trait() {
    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", PaaTrustStore::new())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock());
    let harness = TestHarness::new();
    let adapter = Arc::new(NativeMatterAdapter::new(config, vault).unwrap());
    let _handle = harness
        .mount_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .await
        .unwrap();
    adapter.wait_ready().await.unwrap();
    assert!(adapter.local_addr().is_some());
    harness.shutdown();
}

#[tokio::test]
async fn combined_on_off_and_door_lock_endpoint_preserves_critical_isolation_over_real_udp() {
    let ep_combo = EndpointId::new(1);
    let mut rng = DetRng::new(43);
    let sim_config = SimConfig {
        passcode: Passcode::new(PASSCODE).unwrap(),
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        now: fixed_unix(),
        endpoints: vec![SimEndpoint {
            id: ep_combo,
            device_types: vec![0x000A],
            // OnOff (0x0006) sorts BEFORE Descriptor (0x001D) and DoorLock (0x0101).
            clusters: vec![
                sim_cluster(on_off::ID, vec![(0x0000, TlvValue::Bool(true))]),
                sim_cluster(door_lock::ID, vec![(0x0000, TlvValue::UInt(1))]),
            ],
        }],
    };
    let sim = UdpSimNode::spawn(43, SimulatedNode::new(sim_config, &mut rng).unwrap()).await;

    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", sim.trust_store())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(4))
        .with_commission_timeout(Duration::from_secs(8));

    let harness = TestHarness::new();
    let adapter = NativeMatterAdapter::new(config.clone(), vault).unwrap();
    let _handle = harness.mount_app(adapter.app()).await.unwrap();

    let node_id = adapter
        .commission(manual_payload(PASSCODE, DISCRIMINATOR), sim.addr())
        .await
        .unwrap();
    wait_for_subscribed(&adapter, node_id).await;

    let combo_path = config.endpoint_path(node_id, ep_combo);
    wait_for_path(&harness, &combo_path).await;

    // Wait for initial availability@1 Fact so priming has completely flushed onto the bus.
    let _avail = harness
        .next_fact_matching(&combo_path, schemas::availability(), WAIT)
        .await
        .unwrap();

    // Verify totem-core's immutable ThingRecord accepted ONLY lock@1 and never switch@1.
    let thing_id = harness
        .bus()
        .paths()
        .resolve(&Path::new(&combo_path).unwrap())
        .expect("combined lock endpoint must be mounted");
    let record = harness
        .bus()
        .paths()
        .get(thing_id)
        .expect("combined lock ThingRecord must exist");
    assert_eq!(record.schemas_accepted, vec![schemas::lock()]);
    assert!(
        !record.schemas_emitted.contains(&schemas::switch()),
        "Critical DoorLock endpoint must never register switch@1: {:?}",
        record.schemas_emitted
    );
    assert!(record.schemas_emitted.contains(&schemas::lock()));

    // Mutate OnOff on the device after priming as well: still zero switch@1 Facts ever emitted.
    sim.set_attribute(
        ConcreteAttributePath {
            endpoint: ep_combo,
            cluster: on_off::ID,
            attribute: on_off::ON_OFF,
        },
        TlvValue::Bool(false),
    );
    let spurious_switch = harness
        .next_fact_matching(&combo_path, schemas::switch(), Duration::from_millis(150))
        .await;
    assert!(
        spurious_switch.is_err(),
        "combined OnOff + DoorLock endpoint must emit zero switch@1 Facts, got {spurious_switch:?}"
    );

    // A Standard switch@1 Request targeting the combined endpoint must fail closed without
    // invoking OnOff on the device.
    let bypass = harness
        .request(&combo_path, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(bypass.schema, schemas::adapter_error());
    assert!(
        sim.invocations()
            .iter()
            .all(|i| i.path.cluster != on_off::ID),
        "refused switch@1 Request must never invoke OnOff on a DoorLock endpoint"
    );

    harness.shutdown();
}

#[tokio::test]
async fn controller_bus_management_surface_enforces_owner_only_and_drives_full_lifecycle() {
    use totem_adapter_sdk::totem_core::{
        CriticalRule, DeliveryClass, Event, Grant, GrantEffect, GrantTarget, Origin, PathGlob,
        PrincipalKind, Provenance, Route, RouteFilter, SchemaName, SubscriberClass,
    };

    let mut rng = DetRng::new(71);
    let sim = UdpSimNode::spawn(71, SimulatedNode::new(default_sim_config(), &mut rng).unwrap())
        .await;

    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", sim.trust_store())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(4))
        .with_commission_timeout(Duration::from_secs(8));

    let harness = TestHarness::new();
    let adapter = NativeMatterAdapter::new(config.clone(), vault).unwrap();
    let _handle = harness.mount_app(adapter.app()).await.unwrap();

    let ctrl_path = "/matter/controller";
    let s_commission = SchemaName::parse("matter.commission@1").unwrap();
    let s_nodes = SchemaName::parse("matter.nodes@1").unwrap();
    let s_open_window = SchemaName::parse("matter.open_window@1").unwrap();
    let s_remove = SchemaName::parse("matter.remove_node@1").unwrap();

    let ctrl_tid = harness
        .bus()
        .paths()
        .resolve(&Path::new(ctrl_path).unwrap())
        .expect("/matter/controller must be mounted on startup");

    // Invariant 11: pairing-code schemas are ephemeral and must never reach Storage observers.
    assert!(
        harness.bus().schemas().is_ephemeral(&s_commission),
        "matter.commission@1 must be ephemeral"
    );
    assert!(
        harness.bus().schemas().is_ephemeral(&s_open_window),
        "matter.open_window@1 must be ephemeral"
    );

    let storage_probe_principal = PrincipalId::new("/recorders/matter-probe").unwrap();
    harness.bus().grants().register_principal(
        storage_probe_principal.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Storage,
    );
    harness
        .bus()
        .grants()
        .add_grant(Grant::new(
            storage_probe_principal.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let storage_probe = harness.bus().subscribe(Route::observer(
        storage_probe_principal,
        SubscriberClass::Storage,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 4096 },
    ));

    // 1. Register family, guest, agent, and delegated owner principals, giving every one of them
    //    explicit Request/Receive grants on /matter/** so we prove the adapter enforces
    //    acts_as_owner + !llm_derived itself even if bus grants are broad.
    let family = PrincipalId::new("/principals/family-member").unwrap();
    let guest = PrincipalId::new("/principals/guest-visitor").unwrap();
    let agent = PrincipalId::new("/principals/assistant-agent").unwrap();
    let delegated_owner = PrincipalId::new("/principals/co-owner").unwrap();

    for (p, kind) in [
        (&family, PrincipalKind::Human),
        (&guest, PrincipalKind::Human),
        (&agent, PrincipalKind::LlmAgent),
        (&delegated_owner, PrincipalKind::Human),
    ] {
        harness
            .bus()
            .grants()
            .register_principal(p.clone(), kind, SubscriberClass::Standard);
        for action in [BusAction::Request, BusAction::Receive] {
            harness
                .bus()
                .grants()
                .add_grant(Grant::new(
                    p.clone(),
                    action,
                    GrantTarget::PathGlob(PathGlob::new("/matter/**").unwrap()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ))
                .unwrap();
        }
    }
    harness
        .bus()
        .grants()
        .set_critical_rule(delegated_owner.clone(), CriticalRule::Owner);

    let manual_code_str = ManualPairingCode {
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap().short(),
        passcode: Passcode::new(PASSCODE).unwrap(),
        vendor_product: None,
    }
    .digits();

    let payloads: Vec<(SchemaName, serde_json::Value)> = vec![
        (
            s_commission.clone(),
            json!({
                "code": manual_code_str,
                "host": sim.addr().ip().to_string(),
                "port": sim.addr().port(),
            }),
        ),
        (s_nodes.clone(), json!({})),
        (s_open_window.clone(), json!({ "node_id": 2 })),
        (s_remove.clone(), json!({ "node_id": 2 })),
    ];

    // Family, guest, and agent are refused on every management schema.
    for (who, origin) in [
        (&family, Origin::Human),
        (&guest, Origin::Human),
        (&agent, Origin::LlmDerived),
    ] {
        for (schema, payload) in &payloads {
            let req = Event::request(
                ctrl_tid,
                Path::new(ctrl_path).unwrap(),
                schema.clone(),
                payload.clone(),
                5_000,
                who.clone(),
                origin,
            );
            let reply = harness.bus().request(req).await.unwrap();
            assert_eq!(
                reply.schema,
                schemas::adapter_error(),
                "{who} must be refused on {schema}, got {reply:?}"
            );
            assert_eq!(reply.payload["code"], json!("denied"));
        }
    }

    // Even an owner carrying llm_derived or tainted_by_external provenance is refused.
    for (llm_derived, tainted) in [(true, false), (false, true), (true, true)] {
        for (schema, payload) in &payloads {
            let req = Event::request(
                ctrl_tid,
                Path::new(ctrl_path).unwrap(),
                schema.clone(),
                payload.clone(),
                5_000,
                delegated_owner.clone(),
                Origin::Human,
            )
            .with_provenance(Provenance {
                origin: Origin::Human,
                llm_derived,
                tainted_by_external: tainted,
            });
            let reply = harness.bus().request(req).await.unwrap();
            assert_eq!(
                reply.schema,
                schemas::adapter_error(),
                "tainted owner (llm={llm_derived}, ext={tainted}) must be refused on {schema}"
            );
            assert_eq!(reply.payload["code"], json!("denied"));
        }
    }
    assert!(!sim.is_commissioned(), "refused requests must never commission");

    // 2. Delegated owner with clean provenance can list (empty initially).
    let list0 = harness
        .bus()
        .request(Event::request(
            ctrl_tid,
            Path::new(ctrl_path).unwrap(),
            s_nodes.clone(),
            json!({}),
            5_000,
            delegated_owner.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert_eq!(list0.schema, s_nodes);
    assert_eq!(list0.payload["nodes"], json!([]));

    // 3. Reject non-local / metadata IP and bad pairing code cleanly.
    for bad_host in ["8.8.8.8", "169.254.169.254", "fd00:ec2::254"] {
        let reply = harness
            .request(
                ctrl_path,
                s_commission.clone(),
                json!({ "code": manual_code_str, "host": bad_host, "port": 5540 }),
            )
            .await
            .unwrap();
        assert_eq!(reply.schema, schemas::adapter_error());
        assert_eq!(reply.payload["code"], json!("non_local_address"));
    }

    let bad_code_reply = harness
        .request(
            ctrl_path,
            s_commission.clone(),
            json!({ "code": "00000000000", "host": "127.0.0.1", "port": sim.addr().port() }),
        )
        .await
        .unwrap();
    assert_eq!(bad_code_reply.schema, schemas::adapter_error());
    assert_eq!(bad_code_reply.payload["code"], json!("invalid_code"));

    // 4. Commission via matter.commission@1.
    let comm_reply = harness
        .request(
            ctrl_path,
            s_commission.clone(),
            json!({
                "code": manual_code_str,
                "host": sim.addr().ip().to_string(),
                "port": sim.addr().port(),
            }),
        )
        .await
        .unwrap();
    assert_eq!(comm_reply.schema, s_commission, "got {comm_reply:?}");
    let node_id_num = comm_reply.payload["node_id"].as_u64().expect("node_id");
    assert_eq!(comm_reply.payload["vendor_id"], json!(0xFFF1));
    assert_eq!(comm_reply.payload["product_id"], json!(0x8000));
    let node_id = totem_matter::ids::NodeId::new(node_id_num).unwrap();
    wait_for_subscribed(&adapter, node_id).await;
    wait_for_path(&harness, &config.endpoint_path(node_id, EP_LIGHT)).await;

    // 5. List via matter.nodes@1.
    let list1 = harness
        .request(ctrl_path, s_nodes.clone(), json!({}))
        .await
        .unwrap();
    assert_eq!(list1.schema, s_nodes);
    let nodes = list1.payload["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["node_id"], json!(node_id_num));
    assert_eq!(nodes[0]["vendor_id"], json!(0xFFF1));
    assert_eq!(nodes[0]["product_id"], json!(0x8000));
    assert_eq!(nodes[0]["reachable"], json!(true));
    assert_eq!(nodes[0]["subscribed"], json!(true));
    assert!(!nodes[0]["endpoints"].as_array().unwrap().is_empty());

    // 6. Open multi-admin window via matter.open_window@1 (reject out-of-range timeout first).
    let bad_timeout = harness
        .request(
            ctrl_path,
            s_open_window.clone(),
            json!({ "node_id": node_id_num, "timeout_secs": 30 }),
        )
        .await
        .unwrap();
    assert_eq!(bad_timeout.schema, schemas::adapter_error());
    assert_eq!(bad_timeout.payload["code"], json!("invalid_timeout"));

    let win = harness
        .request(
            ctrl_path,
            s_open_window.clone(),
            json!({ "node_id": node_id_num, "timeout_secs": 180 }),
        )
        .await
        .unwrap();
    assert_eq!(win.schema, s_open_window, "got {win:?}");
    let manual = win.payload["manual_code"].as_str().expect("manual_code");
    let manual_digits = win.payload["manual_code_digits"]
        .as_str()
        .expect("manual_code_digits");
    let qr = win.payload["qr_payload"].as_str().expect("qr_payload");
    assert!(qr.starts_with("MT:"), "expected MT: QR payload, got {qr}");
    let parsed_manual = OnboardingPayload::parse(manual).expect("manual code parses");
    let parsed_qr = OnboardingPayload::parse(qr).expect("QR payload parses");
    assert_eq!(parsed_manual.passcode(), parsed_qr.passcode());
    assert!(sim.window_open());

    // 7. Remove node via matter.remove_node@1.
    let rem = harness
        .request(
            ctrl_path,
            s_remove.clone(),
            json!({ "node_id": node_id_num }),
        )
        .await
        .unwrap();
    assert_eq!(rem.schema, s_remove, "got {rem:?}");
    assert_eq!(rem.payload["removed"], json!(true));
    assert!(!sim.is_commissioned());

    let list2 = harness
        .request(ctrl_path, s_nodes.clone(), json!({}))
        .await
        .unwrap();
    assert_eq!(list2.payload["nodes"], json!([]));

    // Removing again returns unknown_node.
    let rem_again = harness
        .request(
            ctrl_path,
            s_remove.clone(),
            json!({ "node_id": node_id_num }),
        )
        .await
        .unwrap();
    assert_eq!(rem_again.schema, schemas::adapter_error());
    assert_eq!(rem_again.payload["code"], json!("unknown_node"));

    // 8. Verify the Storage-class observer saw non-ephemeral controller events (proving the
    //    probe was active) and never received matter.commission@1 or matter.open_window@1 or any
    //    raw pairing code / minted passcode payload.
    let mut storage_events = Vec::new();
    while let Some(delivery) = storage_probe.try_recv() {
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        storage_events.push(delivery.event);
    }
    assert!(
        storage_events.iter().any(|ev| ev.schema == s_nodes),
        "storage observer should receive non-ephemeral matter.nodes@1 events"
    );
    for ev in &storage_events {
        assert_ne!(
            ev.schema, s_commission,
            "Storage observer must never receive ephemeral matter.commission@1: {ev:?}"
        );
        assert_ne!(
            ev.schema, s_open_window,
            "Storage observer must never receive ephemeral matter.open_window@1: {ev:?}"
        );
        let serialized = ev.payload.to_string();
        for secret in [&manual_code_str, manual, manual_digits, qr] {
            assert!(
                !serialized.contains(secret),
                "Storage observer event {} leaked pairing secret",
                ev.schema
            );
        }
    }

    harness.shutdown();
}

#[tokio::test]
async fn identify_projection_and_command_dispatch_over_real_udp() {
    use totem_matter::clusters::{descriptor, identify, ClusterCommand};

    let ep_ident_light = EndpointId::new(1);
    let ep_plain_sensor = EndpointId::new(2);
    let mut rng = DetRng::new(89);

    let sim_config = SimConfig {
        passcode: Passcode::new(PASSCODE).unwrap(),
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        now: fixed_unix(),
        endpoints: vec![
            SimEndpoint {
                id: ep_ident_light,
                device_types: vec![0x0100],
                clusters: vec![
                    sim_cluster(
                        identify::ID,
                        vec![
                            (identify::IDENTIFY_TIME.get(), TlvValue::UInt(0)),
                            (identify::IDENTIFY_TYPE.get(), TlvValue::UInt(2)),
                        ],
                    ),
                    sim_cluster(on_off::ID, vec![(0x0000, TlvValue::Bool(false))]),
                ],
            },
            SimEndpoint {
                id: ep_plain_sensor,
                device_types: vec![0x0302],
                clusters: vec![sim_cluster(
                    temperature_measurement::ID,
                    vec![(0x0000, TlvValue::Int(2200))],
                )],
            },
        ],
    };
    let sim = UdpSimNode::spawn(89, SimulatedNode::new(sim_config, &mut rng).unwrap()).await;

    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", sim.trust_store())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(4))
        .with_commission_timeout(Duration::from_secs(8));

    let harness = TestHarness::new();
    let adapter = NativeMatterAdapter::new(config.clone(), vault).unwrap();
    let _handle = harness.mount_app(adapter.app()).await.unwrap();

    // Schema descriptor must be registered on the bus with Standard safety, non-retained.
    let bus_schema = harness
        .bus()
        .schemas()
        .get(&schemas::identify_request())
        .expect("identify.request@1 must be registered on the bus");
    assert_eq!(bus_schema.safety, SafetyClass::Standard);
    assert!(!bus_schema.retained);

    let node_id = adapter
        .commission(manual_payload(PASSCODE, DISCRIMINATOR), sim.addr())
        .await
        .unwrap();
    wait_for_subscribed(&adapter, node_id).await;

    let light_path = config.endpoint_path(node_id, ep_ident_light);
    let sensor_path = config.endpoint_path(node_id, ep_plain_sensor);
    wait_for_path(&harness, &light_path).await;
    wait_for_path(&harness, &sensor_path).await;

    // EP 1 exposes Identify 0x0003 -> ThingRecord accepts identify.request@1 (and never emits it).
    let light_tid = harness
        .bus()
        .paths()
        .resolve(&Path::new(&light_path).unwrap())
        .unwrap();
    let light_rec = harness.bus().paths().get(light_tid).unwrap();
    assert!(
        light_rec
            .schemas_accepted
            .contains(&schemas::identify_request()),
        "Identify-capable endpoint must accept identify.request@1: {:?}",
        light_rec.schemas_accepted
    );
    assert!(
        !light_rec
            .schemas_emitted
            .contains(&schemas::identify_request()),
        "identify.request@1 must not be listed in schemas_emitted"
    );

    // EP 2 lacks Identify 0x0003 -> ThingRecord does NOT accept identify.request@1.
    let sensor_tid = harness
        .bus()
        .paths()
        .resolve(&Path::new(&sensor_path).unwrap())
        .unwrap();
    let sensor_rec = harness.bus().paths().get(sensor_tid).unwrap();
    assert!(!sensor_rec
        .schemas_accepted
        .contains(&schemas::identify_request()));

    // Unsupported endpoint refuses identify.request@1 without sending any UDP invocation.
    let unsupported_resp = harness
        .request(&sensor_path, schemas::identify_request(), json!({}))
        .await
        .unwrap();
    assert_eq!(unsupported_resp.schema, schemas::adapter_error());
    assert_eq!(unsupported_resp.payload["code"], json!("unsupported_schema"));
    assert!(sim
        .invocations()
        .iter()
        .all(|i| i.path.cluster != identify::ID));

    // Invalid durations fail closed before touching UDP.
    for bad in [
        json!({ "duration_s": 0 }),
        json!({ "duration_s": 61 }),
        json!({ "duration_s": "10" }),
    ] {
        let bad_resp = harness
            .request(&light_path, schemas::identify_request(), bad.clone())
            .await
            .unwrap();
        assert_eq!(bad_resp.schema, schemas::adapter_error());
        assert_eq!(bad_resp.payload["code"], json!("invalid_duration"));
    }
    assert!(sim
        .invocations()
        .iter()
        .all(|i| i.path.cluster != identify::ID));

    // Valid identify.request@1 dispatches Matter Identify cluster 0x0003 command 0x00 to EP 1
    // over encrypted CASE UDP (untimed).
    let resp = harness
        .request(
            &light_path,
            schemas::identify_request(),
            json!({ "duration_s": 15 }),
        )
        .await
        .unwrap();
    if resp.schema == schemas::identify_request() {
        assert_eq!(resp.payload, json!({ "duration_s": 15 }));
    } else {
        assert_eq!(resp.schema, schemas::adapter_error());
        assert_eq!(resp.payload["code"], json!("matter_command_failed"));
    }
    let identify_invocations: Vec<_> = sim
        .invocations()
        .into_iter()
        .filter(|i| i.path.cluster == identify::ID)
        .collect();
    assert_eq!(
        identify_invocations.len(),
        1,
        "expected one Matter Identify invocation on EP 1"
    );
    assert_eq!(identify_invocations[0].path.endpoint, ep_ident_light);
    assert_eq!(identify_invocations[0].path.cluster, identify::ID);
    assert_eq!(
        identify_invocations[0].path.command,
        identify::Identify::COMMAND
    );
    assert!(!identify_invocations[0].timed);

    // Unreachable bridged endpoint with Identify cluster must return node_unavailable
    // without dispatching a UDP command.
    let ep_bridged_light = EndpointId::new(3);
    harness.shutdown();

    let mut rng_bridged = DetRng::new(93);
    let sim_config_bridged = SimConfig {
        passcode: Passcode::new(PASSCODE).unwrap(),
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        now: fixed_unix(),
        endpoints: vec![SimEndpoint {
            id: ep_bridged_light,
            device_types: vec![0x0100, 0x0013],
            clusters: vec![
                sim_cluster(
                    bridged_device_basic_information::ID,
                    vec![
                        (0x0005, TlvValue::Utf8("Hall Lamp".to_string())),
                        (0x0011, TlvValue::Bool(false)),
                    ],
                ),
                sim_cluster(
                    identify::ID,
                    vec![(identify::IDENTIFY_TIME.get(), TlvValue::UInt(0))],
                ),
                sim_cluster(on_off::ID, vec![(0x0000, TlvValue::Bool(false))]),
            ],
        }],
    };
    let bridged_sim = UdpSimNode::spawn(
        93,
        SimulatedNode::new(sim_config_bridged, &mut rng_bridged).unwrap(),
    )
    .await;
    let vault_b = Arc::new(VaultStore::in_memory());
    let config_b = NativeMatterConfig::new("/matter", bridged_sim.trust_store())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(4))
        .with_commission_timeout(Duration::from_secs(8));
    let harness_b = TestHarness::new();
    let adapter_b = NativeMatterAdapter::new(config_b.clone(), vault_b).unwrap();
    let _handle_b = harness_b.mount_app(adapter_b.app()).await.unwrap();
    let node_id_b = adapter_b
        .commission(manual_payload(PASSCODE, DISCRIMINATOR), bridged_sim.addr())
        .await
        .unwrap();
    wait_for_subscribed(&adapter_b, node_id_b).await;
    let bridged_path = config_b.endpoint_path(node_id_b, ep_bridged_light);
    wait_for_path(&harness_b, &bridged_path).await;
    let _down = harness_b
        .next_fact_matching(&bridged_path, schemas::availability(), WAIT)
        .await
        .unwrap();

    let unreach_resp = harness_b
        .request(&bridged_path, schemas::identify_request(), json!({}))
        .await
        .unwrap();
    assert_eq!(unreach_resp.schema, schemas::adapter_error());
    assert_eq!(unreach_resp.payload["code"], json!("node_unavailable"));
    assert!(bridged_sim
        .invocations()
        .iter()
        .all(|i| i.path.cluster != identify::ID));
    harness_b.shutdown();

    // Second node: root endpoint 0 advertises Identify 0x0003 while functional EP 1 does not.
    // EP 1 should inherit identify.request@1 and target endpoint 0 on the wire.
    let mut rng2 = DetRng::new(97);
    let sim_config_root = SimConfig {
        passcode: Passcode::new(PASSCODE).unwrap(),
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        now: fixed_unix(),
        endpoints: vec![SimEndpoint {
            id: ep_ident_light,
            device_types: vec![0x0100],
            clusters: vec![sim_cluster(
                on_off::ID,
                vec![(0x0000, TlvValue::Bool(true))],
            )],
        }],
    };
    let mut root_node = SimulatedNode::new(sim_config_root, &mut rng2).unwrap();
    root_node.set_attribute(
        ConcreteAttributePath {
            endpoint: EndpointId::new(0),
            cluster: descriptor::ID,
            attribute: descriptor::SERVER_LIST,
        },
        TlvValue::Array(vec![
            TlvValue::UInt(u64::from(descriptor::ID.get())),
            TlvValue::UInt(u64::from(basic_information::ID.get())),
            TlvValue::UInt(u64::from(identify::ID.get())),
        ]),
    );
    let root_sim = UdpSimNode::spawn(97, root_node).await;

    let vault2 = Arc::new(VaultStore::in_memory());
    let config2 = NativeMatterConfig::new("/matter", root_sim.trust_store())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(4))
        .with_commission_timeout(Duration::from_secs(8));

    let harness2 = TestHarness::new();
    let adapter2 = NativeMatterAdapter::new(config2.clone(), vault2).unwrap();
    let _handle2 = harness2.mount_app(adapter2.app()).await.unwrap();

    let node_id2 = adapter2
        .commission(manual_payload(PASSCODE, DISCRIMINATOR), root_sim.addr())
        .await
        .unwrap();
    wait_for_subscribed(&adapter2, node_id2).await;

    let light_path2 = config2.endpoint_path(node_id2, ep_ident_light);
    wait_for_path(&harness2, &light_path2).await;

    let light_tid2 = harness2
        .bus()
        .paths()
        .resolve(&Path::new(&light_path2).unwrap())
        .unwrap();
    let light_rec2 = harness2.bus().paths().get(light_tid2).unwrap();
    assert!(
        light_rec2
            .schemas_accepted
            .contains(&schemas::identify_request()),
        "non-bridged endpoint should inherit identify.request@1 from root endpoint 0"
    );

    let _resp2 = harness2
        .request(&light_path2, schemas::identify_request(), json!({}))
        .await
        .unwrap();
    let root_identify_invocations: Vec<_> = root_sim
        .invocations()
        .into_iter()
        .filter(|i| i.path.cluster == identify::ID)
        .collect();
    assert_eq!(root_identify_invocations.len(), 1);
    assert_eq!(root_identify_invocations[0].path.endpoint, EndpointId::new(0));
    assert_eq!(
        root_identify_invocations[0].path.command,
        identify::Identify::COMMAND
    );
    assert!(!root_identify_invocations[0].timed);

    harness2.shutdown();
}

#[tokio::test]
async fn native_matter_reports_connected_health_with_zero_nodes() {
    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", PaaTrustStore::new())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_commission_timeout(Duration::from_millis(250));
    let harness = TestHarness::new();
    let adapter = NativeMatterAdapter::new(config, vault).unwrap();
    let _handle = harness.mount_app(adapter.app()).await.unwrap();

    let health_path = "/matter/connection";
    let health_schema = totem_core::SchemaName::adapter_health();
    let health = harness
        .next_fact_matching(health_path, health_schema.clone(), Duration::from_millis(500))
        .await
        .expect("native Matter adapter must publish adapter.health@1 once ready with 0 nodes");
    assert_eq!(health.payload["status"], json!("running"));
    assert_eq!(health.payload["adapter"], json!("matter-native"));
    assert!(adapter.nodes().is_empty());

    // A per-peer commissioning failure (unreachable peer / UDP send error) must not flip
    // whole-adapter health away from running.
    let manual_code = match manual_payload(PASSCODE, DISCRIMINATOR) {
        OnboardingPayload::Manual(m) => m.digits(),
        OnboardingPayload::Qr(_) => unreachable!(),
    };
    let s_commission = totem_core::SchemaName::parse("matter.commission@1").unwrap();
    let err_resp = harness
        .request(
            "/matter/controller",
            s_commission,
            json!({
                "code": manual_code,
                "host": "127.0.0.1",
                "port": 1,
            }),
        )
        .await
        .unwrap();
    assert_eq!(err_resp.schema, totem_adapter_sdk::schemas::adapter_error());

    if let Ok(next_health) = harness
        .next_fact_matching(health_path, health_schema, Duration::from_millis(150))
        .await
    {
        assert_eq!(
            next_health.payload["status"],
            json!("running"),
            "per-peer UDP error must not degrade whole-adapter health: {next_health:?}"
        );
    }

    harness.shutdown();
}

#[tokio::test]
async fn remove_node_unmounts_endpoints_and_recommission_leaves_zero_offline_duplicates() {
    use totem_adapter_sdk::totem_core::SchemaName;

    let mut rng = DetRng::new(107);
    let sim = UdpSimNode::spawn(
        107,
        SimulatedNode::new(default_sim_config(), &mut rng).unwrap(),
    )
    .await;
    let sim_recommission = UdpSimNode::spawn(
        109,
        SimulatedNode::new(default_sim_config(), &mut rng).unwrap(),
    )
    .await;
    let mut trust = sim.trust_store();
    trust.add_der(&sim_recommission.paa_der).unwrap();

    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", trust)
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(4))
        .with_commission_timeout(Duration::from_secs(8));

    let harness = TestHarness::new();
    let adapter = NativeMatterAdapter::new(config.clone(), Arc::clone(&vault)).unwrap();
    let _handle = harness.mount_app(adapter.app()).await.unwrap();

    let ctrl_path = "/matter/controller";
    let s_commission = SchemaName::parse("matter.commission@1").unwrap();
    let s_remove = SchemaName::parse("matter.remove_node@1").unwrap();
    let manual_code = ManualPairingCode {
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap().short(),
        passcode: Passcode::new(PASSCODE).unwrap(),
        vendor_product: None,
    }
    .digits();

    // 1. Commission node and verify all 4 endpoint Things are mounted with retained facts.
    let comm1 = harness
        .request(
            ctrl_path,
            s_commission.clone(),
            json!({
                "code": manual_code,
                "host": sim.addr().ip().to_string(),
                "port": sim.addr().port(),
            }),
        )
        .await
        .unwrap();
    assert_eq!(comm1.schema, s_commission, "got {comm1:?}");
    let node1_num = comm1.payload["node_id"].as_u64().expect("node_id");
    let node1 = totem_matter::ids::NodeId::new(node1_num).unwrap();
    wait_for_subscribed(&adapter, node1).await;

    let eps = [EP_LIGHT, EP_LOCK, EP_COVER, EP_BRIDGED_SENSOR];
    let mut node1_paths = Vec::new();
    let mut node1_tids = Vec::new();
    for ep in eps {
        let path_str = config.endpoint_path(node1, ep);
        wait_for_path(&harness, &path_str).await;
        let tid = harness
            .bus()
            .paths()
            .resolve(&Path::new(&path_str).unwrap())
            .expect("endpoint must resolve after commission");
        node1_paths.push(path_str);
        node1_tids.push(tid);
    }
    let _initial_avail = harness
        .next_fact_matching(&node1_paths[0], schemas::availability(), WAIT)
        .await
        .unwrap();
    assert!(
        harness
            .bus()
            .retained_event(node1_tids[0], &schemas::availability())
            .is_some(),
        "mounted endpoint must have retained availability@1 before removal"
    );

    // 2. Remove node via matter.remove_node@1 -> ALL endpoints must be completely unmounted
    //    (NOT left behind in the bus as Offline devices) and vault records cleared.
    let rem = harness
        .request(ctrl_path, s_remove, json!({ "node_id": node1_num }))
        .await
        .unwrap();
    assert_eq!(rem.schema, SchemaName::parse("matter.remove_node@1").unwrap(), "got {rem:?}");
    assert_eq!(rem.payload["removed"], json!(true));
    assert!(!sim.is_commissioned());

    for (path_str, tid) in node1_paths.iter().zip(node1_tids.iter()) {
        assert!(
            harness
                .bus()
                .paths()
                .resolve(&Path::new(path_str).unwrap())
                .is_none(),
            "removed Matter endpoint '{path_str}' must be completely unmounted (not left behind as Offline)"
        );
        assert!(
            !harness.bus().paths().has_mounts(*tid),
            "removed ThingId for '{path_str}' must have zero active mounts"
        );
        assert!(
            harness
                .bus()
                .retained_event(*tid, &schemas::availability())
                .is_none(),
            "removed endpoint '{path_str}' must have its retained availability@1 evicted"
        );
    }

    let remaining_node_paths: Vec<String> = harness
        .bus()
        .paths()
        .list()
        .into_iter()
        .filter(|rec| rec.primary_path.as_str().starts_with("/matter/node/"))
        .map(|rec| rec.primary_path.to_string())
        .collect();
    assert!(
        remaining_node_paths.is_empty(),
        "expected zero /matter/node/* Things after removal, found: {remaining_node_paths:?}"
    );
    assert!(
        VaultFabricStore::new(Arc::clone(&vault), adapter.principal())
            .load_nodes()
            .unwrap()
            .is_empty(),
        "vault must have zero persisted Matter nodes after removal"
    );

    // 3. Re-commission the device (in fresh pairing mode) -> verify only the newly commissioned
    //    node's endpoints exist (zero orphaned offline duplicates from the removed node).
    let comm2 = harness
        .request(
            ctrl_path,
            s_commission.clone(),
            json!({
                "code": manual_code,
                "host": sim_recommission.addr().ip().to_string(),
                "port": sim_recommission.addr().port(),
            }),
        )
        .await
        .unwrap();
    assert_eq!(comm2.schema, s_commission, "got {comm2:?}");
    let node2_num = comm2.payload["node_id"].as_u64().expect("node_id");
    let node2 = totem_matter::ids::NodeId::new(node2_num).unwrap();
    wait_for_subscribed(&adapter, node2).await;

    for ep in eps {
        let path_str = config.endpoint_path(node2, ep);
        wait_for_path(&harness, &path_str).await;
    }

    let mounted_node_paths: Vec<String> = harness
        .bus()
        .paths()
        .list()
        .into_iter()
        .filter(|rec| rec.primary_path.as_str().starts_with("/matter/node/"))
        .map(|rec| rec.primary_path.to_string())
        .collect();
    assert_eq!(
        mounted_node_paths.len(),
        eps.len(),
        "expected exactly {} endpoints after re-commissioning (zero orphaned offline duplicates), found: {mounted_node_paths:?}",
        eps.len()
    );
    let node2_prefix = format!("/matter/node/{}/ep/", node2.get());
    for p in &mounted_node_paths {
        assert!(
            p.starts_with(&node2_prefix),
            "unexpected orphaned endpoint path '{p}' (expected prefix '{node2_prefix}')"
        );
    }

    harness.shutdown();
}

#[tokio::test]
async fn controller_publishes_matter_controller_name_and_availability_lifecycle() {
    use async_trait::async_trait;
    use totem_adapter_sdk::names;
    use totem_adapter_sdk::totem_core::{AdapterContext, AdapterManifest, CoreError};

    struct CleanStopAdapter {
        inner: Arc<NativeMatterAdapter>,
        stop_rx: tokio::sync::watch::Receiver<bool>,
    }

    #[async_trait]
    impl Adapter for CleanStopAdapter {
        fn manifest(&self) -> &AdapterManifest {
            self.inner.manifest()
        }

        async fn run(
            &self,
            ctx: AdapterContext,
            mut sup_shutdown: tokio::sync::watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            let (tx, rx) = tokio::sync::watch::channel(false);
            let mut local_stop = self.stop_rx.clone();
            let bridge = tokio::spawn(async move {
                tokio::select! {
                    _ = local_stop.changed() => {
                        let _ = tx.send(true);
                    }
                    _ = sup_shutdown.changed() => {
                        let _ = tx.send(true);
                    }
                }
            });
            let res = self.inner.run(ctx, rx).await;
            bridge.abort();
            res
        }
    }

    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", PaaTrustStore::new())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock());

    let harness = TestHarness::new();
    let adapter = Arc::new(NativeMatterAdapter::new(config, vault).unwrap());
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let wrapper = Arc::new(CleanStopAdapter {
        inner: Arc::clone(&adapter),
        stop_rx,
    });
    let _handle = harness
        .mount_adapter(wrapper as Arc<dyn Adapter>)
        .await
        .unwrap();
    adapter.wait_ready().await.unwrap();

    let ctrl_path = "/matter/controller";
    let ctrl_tid = harness
        .bus()
        .paths()
        .resolve(&Path::new(ctrl_path).unwrap())
        .expect("/matter/controller must be mounted");
    let ctrl_rec = harness.bus().paths().get(ctrl_tid).unwrap();
    assert!(
        ctrl_rec.schemas_emitted.contains(&names::name()),
        "/matter/controller must declare name@1 in schemas_emitted: {:?}",
        ctrl_rec.schemas_emitted
    );
    assert!(
        ctrl_rec.schemas_emitted.contains(&schemas::availability()),
        "/matter/controller must declare availability@1 in schemas_emitted: {:?}",
        ctrl_rec.schemas_emitted
    );

    let name_fact = harness
        .bus()
        .retained_event(ctrl_tid, &names::name())
        .expect("/matter/controller must publish retained name@1");
    assert_eq!(name_fact.payload, json!({ "name": "Matter Controller" }));

    let avail_up = harness
        .bus()
        .retained_event(ctrl_tid, &schemas::availability())
        .expect("/matter/controller must publish retained availability@1");
    assert_eq!(avail_up.payload, json!({ "status": "up" }));

    // Clean stop must mark /matter/controller availability@1 as down.
    harness.drain_events();
    let _ = stop_tx.send(true);
    let avail_down = harness
        .next_fact_matching(ctrl_path, schemas::availability(), WAIT)
        .await
        .expect("/matter/controller must emit availability@1 = down on clean stop");
    assert_eq!(
        avail_down.payload,
        json!({ "status": "down" }),
        "clean stop must mark /matter/controller down"
    );
    let retained_after = harness
        .bus()
        .retained_event(ctrl_tid, &schemas::availability())
        .expect("retained availability@1 must reflect down state");
    assert_eq!(retained_after.payload, json!({ "status": "down" }));

    harness.shutdown();
}

#[tokio::test]
async fn native_matter_publishes_name_fact_with_custom_label_and_sets_fabric_label() {
    use totem_adapter_sdk::names;
    use totem_adapter_sdk::totem_core::SchemaName;

    let mut rng = DetRng::new(88);
    let sim = UdpSimNode::spawn(88, SimulatedNode::new(default_sim_config(), &mut rng).unwrap())
        .await;

    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", sim.trust_store())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(4))
        .with_commission_timeout(Duration::from_secs(8));

    let harness = TestHarness::new();
    let adapter = NativeMatterAdapter::new(config.clone(), Arc::clone(&vault)).unwrap();
    let _handle = harness.mount_app(adapter.app()).await.unwrap();

    let manual_code = match manual_payload(PASSCODE, DISCRIMINATOR) {
        OnboardingPayload::Manual(m) => m.digits(),
        OnboardingPayload::Qr(_) => unreachable!(),
    };
    let s_commission = SchemaName::parse("matter.commission@1").unwrap();
    let resp = harness
        .request(
            "/matter/controller",
            s_commission,
            json!({
                "code": manual_code,
                "host": sim.addr().ip().to_string(),
                "port": sim.addr().port(),
                "name": "Wohnzimmer Heizkörper",
            }),
        )
        .await
        .unwrap();
    assert_eq!(resp.payload["label"], json!("Wohnzimmer Heizkörper"));
    assert_eq!(
        sim.inner.lock().fabric_label(),
        Some("Totem"),
        "commissioning must write default Totem fabric label"
    );

    let node_id = totem_matter::ids::NodeId::new(resp.payload["node_id"].as_u64().unwrap()).unwrap();
    wait_for_subscribed(&adapter, node_id).await;
    let light_path = config.endpoint_path(node_id, EP_LIGHT);
    wait_for_path(&harness, &light_path).await;

    let name_fact = harness
        .next_fact_matching(&light_path, names::name(), WAIT)
        .await
        .expect("mounted endpoint must emit name@1 Fact");
    assert_eq!(name_fact.payload, json!({ "name": "Wohnzimmer Heizkörper" }));

    harness.shutdown();
}
