//! End-to-end tests for `totem matter` CLI commands:
//! - Offline `totem matter parse` (valid QR `MT:`, 11/21-digit manual codes, invalid Verhoeff
//!   checksum, forbidden passcode `11111111`, never printing the raw passcode).
//! - Live loopback UDP `SimulatedNode` + `NativeMatterAdapter` + `ServerAdapter`:
//!   `totem matter add` -> `totem matter list` -> `totem matter share` -> `totem matter remove --yes`,
//!   plus refusal of family, guest and agent tokens on all management operations.

use std::net::SocketAddr;
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rand_core::{TryCryptoRng, TryRng};
use serde_json::{json, Value};
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::Command;

use totem_adapter_matter::{FixedUnixClock, NativeMatterAdapter, NativeMatterConfig};
use totem_adapter_vault::VaultStore;
use totem_core::{
    Adapter, BusAction, EventBus, Grant, GrantEffect, GrantTarget, PathGlob, PrincipalId,
    PrincipalKind, SchemaPattern, SubscriberClass, Supervisor,
};
use totem_matter::attest::PaaTrustStore;
use totem_matter::clock::{Instant as MatterInstant, UnixTime};
use totem_matter::clusters::{basic_information, on_off};
use totem_matter::ids::{ProductId, VendorId};
use totem_matter::im::{AttributeId, ClusterId, EndpointId};
use totem_matter::onboarding::verhoeff;
use totem_matter::onboarding::{
    CommissioningFlow, Discriminator, ManualPairingCode, OnboardingPayload, Passcode, QrPayload,
    RendezvousFlags,
};
use totem_matter::sim::{SimCluster, SimConfig, SimEndpoint, SimulatedNode};
use totem_matter::tlv::TlvValue;
use totem_server::ServerAdapter;

const FIXED_UNIX_SECS: u64 = 1_796_601_600;
const PASSCODE: u32 = 2020_2021;
const DISCRIMINATOR: u16 = 3840;

fn totem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_totem")
}

struct Scratch(tempfile::TempDir);

impl Scratch {
    fn new(label: &str) -> Self {
        Self(tempfile::Builder::new().prefix(label).tempdir().unwrap())
    }
}

fn fixed_unix() -> UnixTime {
    UnixTime::from_unix_seconds(FIXED_UNIX_SECS)
}

fn fixed_clock() -> Arc<FixedUnixClock> {
    Arc::new(FixedUnixClock::new(fixed_unix()))
}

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

fn light_sim_config() -> SimConfig {
    SimConfig {
        passcode: Passcode::new(PASSCODE).unwrap(),
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        now: fixed_unix(),
        endpoints: vec![SimEndpoint {
            id: EndpointId::new(1),
            device_types: vec![0x0100],
            clusters: vec![sim_cluster(
                on_off::ID,
                vec![(0x0000, TlvValue::Bool(false))],
            )],
        }],
    }
}

struct UdpSimNode {
    addr: SocketAddr,
    paa_der: Vec<u8>,
    inner: Arc<Mutex<SimulatedNode>>,
    task: tokio::task::JoinHandle<()>,
}

impl UdpSimNode {
    async fn spawn(seed: u64, mut node: SimulatedNode) -> Self {
        // Set friendly BasicInformation vendor/product names for table display.
        node.set_attribute(
            totem_matter::im::ConcreteAttributePath {
                endpoint: EndpointId::new(0),
                cluster: basic_information::ID,
                attribute: basic_information::VENDOR_NAME,
            },
            TlvValue::Utf8("Acme Matter".to_string()),
        );
        node.set_attribute(
            totem_matter::im::ConcreteAttributePath {
                endpoint: EndpointId::new(0),
                cluster: basic_information::ID,
                attribute: basic_information::PRODUCT_NAME,
            },
            TlvValue::Utf8("Desk Lamp".to_string()),
        );

        let paa_der = node.paa_der().to_vec();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let origin = tokio::time::Instant::now();
        let inner = Arc::new(Mutex::new(node));
        let task_inner = Arc::clone(&inner);

        let task = tokio::spawn(async move {
            let mut rng = DetRng::new(seed ^ 0xA5A5_5A5A);
            let mut buf = vec![0u8; 4096];
            let mut last_peer: Option<SocketAddr> = None;

            loop {
                let next_sleep = {
                    let guard = task_inner.lock();
                    let now_ms =
                        u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                    match guard.next_deadline() {
                        Some(at) => Duration::from_millis(at.as_millis().saturating_sub(now_ms)),
                        None => Duration::from_millis(50),
                    }
                };

                tokio::select! {
                    recv = socket.recv_from(&mut buf) => {
                        let Ok((len, peer)) = recv else { break };
                        last_peer = Some(peer);
                        let now = MatterInstant::from_millis(
                            u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX),
                        );
                        let replies = {
                            let mut guard = task_inner.lock();
                            let mut out = guard.receive(now, &buf[..len], &mut rng);
                            if guard.next_deadline() == Some(MatterInstant::ZERO) {
                                out.extend(guard.tick(now, &mut rng));
                            }
                            out
                        };
                        for pkt in replies {
                            let _ = socket.send_to(&pkt, peer).await;
                        }
                    }
                    () = tokio::time::sleep(next_sleep) => {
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
            task,
        }
    }

    fn trust_store(&self) -> PaaTrustStore {
        let mut store = PaaTrustStore::new();
        store.add_der(&self.paa_der).unwrap();
        store
    }

    fn is_commissioned(&self) -> bool {
        self.inner.lock().is_commissioned()
    }

    fn window_open(&self) -> bool {
        self.inner.lock().window_open()
    }
}

impl Drop for UdpSimNode {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn run_offline(scratch: &Scratch, args: &[&str]) -> Output {
    Command::new(totem_bin())
        .args(args)
        .env_clear()
        .env("HOME", scratch.0.path())
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .current_dir(scratch.0.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .expect("totem runs")
}

async fn run_online(scratch: &Scratch, url: &str, token: &str, args: &[&str]) -> Output {
    Command::new(totem_bin())
        .args(args)
        .env_clear()
        .env("HOME", scratch.0.path())
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("TOTEM_URL", url)
        .env("TOTEM_TOKEN", token)
        .current_dir(scratch.0.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .expect("totem runs")
}

/// Builds a manual pairing code with a valid Verhoeff check digit for a raw (possibly forbidden)
/// passcode so we can test forbidden-passcode rejection separately from checksum rejection.
fn raw_manual_code_with_valid_verhoeff(short_discriminator: u8, raw_passcode: u32) -> String {
    let short = u32::from(short_discriminator & 0x0F);
    let first = short >> 2;
    let chunk2 = ((short & 0x03) << 14) | (raw_passcode & 0x3FFF);
    let chunk3 = raw_passcode >> 14;
    let mut text = format!("{first}{chunk2:05}{chunk3:04}");
    let digits: Vec<u8> = text.bytes().map(|b| b - b'0').collect();
    let check = verhoeff::check_digit(&digits).unwrap();
    text.push(char::from(b'0' + check));
    text
}

#[tokio::test]
async fn offline_matter_parse_accepts_qr_and_manual_and_rejects_bad_checksum_and_forbidden_passcode()
{
    let scratch = Scratch::new("parse");

    // 1. Valid QR payload (`MT:...`), human and `--json`.
    let qr = QrPayload {
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        commissioning_flow: CommissioningFlow::Standard,
        rendezvous: RendezvousFlags::BLE.union(RendezvousFlags::ON_NETWORK),
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        passcode: Passcode::new(PASSCODE).unwrap(),
        extensions: Vec::new(),
    };
    let qr_str = qr.to_string();

    let out = run_offline(&scratch, &["matter", "parse", &qr_str]).await;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("3840"), "stdout: {stdout}");
    assert!(stdout.contains("0xFFF1"), "stdout: {stdout}");
    assert!(stdout.contains("0x8000"), "stdout: {stdout}");
    assert!(stdout.contains("BLE"), "stdout: {stdout}");
    assert!(stdout.contains("On-network"), "stdout: {stdout}");
    assert!(
        !stdout.contains("20202021"),
        "raw passcode must never appear in stdout: {stdout}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("20202021"),
        "raw passcode must never appear in stderr"
    );

    let out_json = run_offline(&scratch, &["--json", "matter", "parse", &qr_str]).await;
    assert!(out_json.status.success());
    let doc_text = String::from_utf8_lossy(&out_json.stdout);
    assert!(!doc_text.contains("20202021"));
    let doc: Value = serde_json::from_str(&doc_text).expect("valid JSON");
    assert_eq!(doc["ok"], json!(true));
    assert_eq!(doc["format"], json!("qr"));
    assert_eq!(doc["discriminator"], json!(3840));
    assert_eq!(doc["short_discriminator"], json!(15));
    assert_eq!(doc["vendor_id"], json!(0xFFF1));
    assert_eq!(doc["product_id"], json!(0x8000));
    assert_eq!(doc["rendezvous"], json!(["ble", "on_network"]));

    // 2. Valid 11-digit manual code (dashed and bare).
    let manual = ManualPairingCode {
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap().short(),
        passcode: Passcode::new(PASSCODE).unwrap(),
        vendor_product: None,
    };
    let digits = manual.digits();
    let dashed = format!("{}-{}-{}", &digits[0..4], &digits[4..7], &digits[7..11]);

    let m_out = run_offline(&scratch, &["--json", "matter", "parse", &dashed]).await;
    assert!(
        m_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&m_out.stderr)
    );
    let m_text = String::from_utf8_lossy(&m_out.stdout);
    assert!(!m_text.contains("20202021"));
    let m_doc: Value = serde_json::from_str(&m_text).expect("valid JSON");
    assert_eq!(m_doc["ok"], json!(true));
    assert_eq!(m_doc["format"], json!("manual"));
    assert_eq!(m_doc["digits_length"], json!(11));
    assert_eq!(m_doc["short_discriminator"], json!(15));

    // 3. Valid 21-digit manual code with vendor and product IDs.
    let manual_21 = ManualPairingCode {
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap().short(),
        passcode: Passcode::new(PASSCODE).unwrap(),
        vendor_product: Some((VendorId::new(0xFFF1), ProductId::new(0x8000))),
    };
    let m21_out = run_offline(&scratch, &["--json", "matter", "parse", &manual_21.digits()]).await;
    assert!(m21_out.status.success());
    let m21_doc: Value = serde_json::from_slice(&m21_out.stdout).expect("valid JSON");
    assert_eq!(m21_doc["digits_length"], json!(21));
    assert_eq!(m21_doc["vendor_id"], json!(0xFFF1));
    assert_eq!(m21_doc["product_id"], json!(0x8000));

    // 4. Invalid Verhoeff checksum -> exit code 2.
    let mut bad_checksum = digits.clone().into_bytes();
    let last = bad_checksum.last_mut().unwrap();
    *last = if *last == b'0' { b'1' } else { b'0' };
    let bad_checksum = String::from_utf8(bad_checksum).unwrap();
    let bad_chk = run_offline(&scratch, &["--json", "matter", "parse", &bad_checksum]).await;
    assert_eq!(bad_chk.status.code(), Some(2));
    let bad_chk_doc: Value = serde_json::from_slice(&bad_chk.stdout).expect("error JSON");
    assert_eq!(bad_chk_doc["error"]["code"], json!("invalid_matter_code"));

    // 5. Forbidden passcode `11111111` (even with valid Verhoeff check digit!) -> exit code 2.
    let forbidden_code = raw_manual_code_with_valid_verhoeff(3, 11_111_111);
    let forb_out = run_offline(&scratch, &["--json", "matter", "parse", &forbidden_code]).await;
    assert_eq!(forb_out.status.code(), Some(2));
    let forb_doc: Value = serde_json::from_slice(&forb_out.stdout).expect("error JSON");
    assert_eq!(forb_doc["error"]["code"], json!("invalid_matter_code"));
    assert!(
        forb_doc["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("forbidden"),
        "expected forbidden passcode error, got {forb_doc}"
    );
}

#[tokio::test]
async fn commission_posts_once_to_the_advertised_controller() {
    use axum::{http::StatusCode, Json, Router};
    let scratch = Scratch::new("controller");
    for path in ["/matter/controller", "/custom/controller"] {
        let (posts, mut received) = tokio::sync::mpsc::channel(2);
        let app = Router::new()
            .route("/v1/paths", axum::routing::get(async move || Json(json!({"paths":[{
                "thing_id":{"id":"00000000-0000-7000-8000-000000000001","generation":1},
                "primary_path":path, "aliases":[], "schemas_emitted":[],
                "schemas_accepted":["matter.nodes@1","matter.commission@1"],
                "created_at":"2026-01-01T00:00:00Z", "mount_timestamps":{}
            }]}))))
            .route("/v1/requests", axum::routing::post(async move |Json(body): Json<Value>| {
                posts.try_send(body).unwrap();
                (StatusCode::NOT_FOUND, Json(json!({"code":"unknown_path","message":"gone"})))
            }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let args = ["--json", "matter", "add", "34970112332", "--port", "5541", "--name", "Lamp"];
        let output = tokio::time::timeout(Duration::from_secs(5), run_online(&scratch, &url, "test", &args)).await.unwrap();
        server.abort();
        assert!(!output.status.success());
        let body = received.try_recv().unwrap();
        assert!(received.try_recv().is_err(), "commission posted twice");
        assert_eq!(body["path"], path);
        assert_eq!(body["schema"], "matter.commission@1");
        assert_eq!(body["payload"], json!({"code":"34970112332","port":5541,"name":"Lamp"}));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_loopback_matter_cli_add_list_share_remove_and_owner_only_enforcement() {
    let scratch = Scratch::new("live");
    let mut rng = DetRng::new(91);
    let sim = UdpSimNode::spawn(91, SimulatedNode::new(light_sim_config(), &mut rng).unwrap()).await;

    let bus = EventBus::new("bus-matter-cli-e2e");
    bus.grants().set_policy_active(true);
    for action in [
        BusAction::Emit,
        BusAction::Receive,
        BusAction::Approve,
        BusAction::Request,
    ] {
        bus.grants()
            .add_grant(Grant::new(
                PrincipalId::root(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let vault = Arc::new(VaultStore::in_memory());
    let config = NativeMatterConfig::new("/matter", sim.trust_store())
        .with_bind_addr("127.0.0.1:0".parse().unwrap())
        .with_clock(fixed_clock())
        .with_request_timeout(Duration::from_secs(5))
        .with_commission_timeout(Duration::from_secs(10));
    let adapter = Arc::new(NativeMatterAdapter::new(config, vault).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let url = format!("http://{http_addr}");
    let server = Arc::new(ServerAdapter::with_listener(listener).unwrap());

    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(server).unwrap();
    supervisor
        .start_root_adapter(Arc::clone(&adapter) as Arc<dyn Adapter>)
        .unwrap();
    adapter.wait_ready().await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let owner_token = bus
        .grants()
        .mint_stream_token(
            &PrincipalId::root(),
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            600,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    // Register family, guest and agent tokens with broad /matter/** grants to prove the
    // controller itself blocks non-owners and agents fail-closed.
    let mut non_owner_tokens = Vec::new();
    for (id, kind) in [
        ("/principals/family", PrincipalKind::Human),
        ("/principals/guest", PrincipalKind::Human),
        ("/principals/agent", PrincipalKind::LlmAgent),
    ] {
        let p = PrincipalId::new(id).unwrap();
        bus.grants()
            .register_principal(p.clone(), kind, SubscriberClass::Standard);
        for action in [BusAction::Request, BusAction::Receive] {
            bus.grants()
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
        let tok = bus
            .grants()
            .mint_stream_token(
                &p,
                GrantTarget::PathGlob(PathGlob::new("/matter/**").unwrap()),
                SchemaPattern::Any,
                600,
            )
            .unwrap()
            .encode_bearer()
            .unwrap();
        non_owner_tokens.push((id, tok));
    }

    let qr_str = QrPayload {
        vendor_id: VendorId::new(0xFFF1),
        product_id: ProductId::new(0x8000),
        commissioning_flow: CommissioningFlow::Standard,
        rendezvous: RendezvousFlags::ON_NETWORK,
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        passcode: Passcode::new(PASSCODE).unwrap(),
        extensions: Vec::new(),
    }
    .to_string();
    let host_str = sim.addr.ip().to_string();
    let port_str = sim.addr.port().to_string();

    // 1. Non-owner tokens (family, guest, agent) are refused on add/list/share/remove with exit 4.
    for (who, tok) in &non_owner_tokens {
        for args in [
            vec![
                "--json",
                "matter",
                "add",
                &qr_str,
                "--host",
                &host_str,
                "--port",
                &port_str,
            ],
            vec!["--json", "matter", "add", &qr_str],
            vec!["--json", "matter", "list"],
            vec!["--json", "matter", "share", "2"],
            vec!["--json", "matter", "remove", "2", "--yes"],
        ] {
            let out = run_online(&scratch, &url, tok, &args).await;
            assert_eq!(
                out.status.code(),
                Some(4),
                "{who} must get exit 4 on {}, stdout={} stderr={}",
                args[2],
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let doc: Value = serde_json::from_slice(&out.stdout).expect("single error JSON");
            assert_eq!(doc["error"]["code"], json!("not_allowed"));
        }
    }
    assert!(!sim.is_commissioned(), "refused tokens must never commission");

    // 2. Non-local / metadata IP is rejected cleanly before commissioning.
    let bad_ip = run_online(
        &scratch,
        &url,
        &owner_token,
        &[
            "--json",
            "matter",
            "add",
            &qr_str,
            "--host",
            "169.254.169.254",
            "--port",
            "5540",
        ],
    )
    .await;
    assert_eq!(bad_ip.status.code(), Some(2));
    let bad_ip_doc: Value = serde_json::from_slice(&bad_ip.stdout).unwrap();
    assert_eq!(bad_ip_doc["error"]["code"], json!("non_local_address"));

    // 3. `totem matter add` commissions the loopback UDP simulated node.
    let add_out = run_online(
        &scratch,
        &url,
        &owner_token,
        &[
            "--json",
            "matter",
            "add",
            &qr_str,
            "--host",
            &host_str,
            "--port",
            &port_str,
            "--name",
            "  Desk Lamp  ",
        ],
    )
    .await;
    assert!(
        add_out.status.success(),
        "add failed: stdout={} stderr={}",
        String::from_utf8_lossy(&add_out.stdout),
        String::from_utf8_lossy(&add_out.stderr)
    );
    let add_doc: Value = serde_json::from_slice(&add_out.stdout).expect("valid JSON");
    assert_eq!(add_doc["ok"], json!(true));
    assert_eq!(add_doc["label"], json!("Desk Lamp"));
    let node_id_num = add_doc["node_id"].as_u64().expect("node_id");
    assert_eq!(add_doc["vendor_id"], json!(0xFFF1));
    assert_eq!(add_doc["product_id"], json!(0x8000));
    assert!(sim.is_commissioned());

    // Wait briefly until wildcard subscription populates endpoints and BasicInformation.
    let node_id = totem_matter::ids::NodeId::new(node_id_num).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if adapter.is_subscribed(node_id)
            && adapter
                .handle()
                .node_summary(node_id)
                .is_some_and(|s| !s.endpoints.is_empty() && s.product_name.is_some())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(adapter.is_subscribed(node_id));

    // 4. `totem matter list` (human table + `--json`).
    let list_human = run_online(&scratch, &url, &owner_token, &["matter", "list"]).await;
    assert!(list_human.status.success());
    let list_text = String::from_utf8_lossy(&list_human.stdout);
    assert!(list_text.contains(&node_id_num.to_string()), "{list_text}");
    assert!(list_text.contains("Desk Lamp"), "{list_text}");
    assert!(list_text.contains("Acme Matter"), "{list_text}");
    assert!(list_text.contains("Online (subscribed)"), "{list_text}");

    let list_json = run_online(&scratch, &url, &owner_token, &["--json", "matter", "list"]).await;
    assert!(list_json.status.success());
    let list_doc: Value = serde_json::from_slice(&list_json.stdout).unwrap();
    assert_eq!(list_doc["ok"], json!(true));
    assert_eq!(list_doc["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(list_doc["nodes"][0]["node_id"], json!(node_id_num));
    assert_eq!(list_doc["nodes"][0]["reachable"], json!(true));
    assert_eq!(list_doc["nodes"][0]["subscribed"], json!(true));

    // 4b. `totem matter inspect <node_id>` (human + `--json` + unknown node).
    let node_str = node_id_num.to_string();
    let inspect_human = run_online(&scratch, &url, &owner_token, &["matter", "inspect", &node_str]).await;
    assert!(
        inspect_human.status.success(),
        "inspect failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inspect_human.stdout),
        String::from_utf8_lossy(&inspect_human.stderr)
    );
    let inspect_text = String::from_utf8_lossy(&inspect_human.stdout);
    assert!(inspect_text.contains(&node_str), "{inspect_text}");
    assert!(inspect_text.contains("Desk Lamp"), "{inspect_text}");
    assert!(inspect_text.contains("Acme Matter"), "{inspect_text}");
    assert!(inspect_text.contains("Endpoints ("), "{inspect_text}");
    assert!(inspect_text.contains("Fabrics"), "{inspect_text}");
    assert!(!inspect_text.contains('\u{2014}'), "no em dash: {inspect_text}");
    assert!(!inspect_text.contains('\u{00b7}'), "no middle dot: {inspect_text}");

    let inspect_json =
        run_online(&scratch, &url, &owner_token, &["--json", "matter", "inspect", &node_str]).await;
    assert!(inspect_json.status.success());
    let inspect_doc: Value = serde_json::from_slice(&inspect_json.stdout).unwrap();
    assert_eq!(inspect_doc["ok"], json!(true));
    assert_eq!(inspect_doc["node_id"], json!(node_id_num));
    assert!(inspect_doc["endpoints"].is_array());

    let missing_inspect =
        run_online(&scratch, &url, &owner_token, &["--json", "matter", "inspect", "999999"]).await;
    assert_eq!(missing_inspect.status.code(), Some(5));

    // 5. `totem matter share <node_id> --timeout-secs 180` opens a multi-admin window.
    let share_out = run_online(
        &scratch,
        &url,
        &owner_token,
        &[
            "--json",
            "matter",
            "share",
            &node_str,
            "--timeout-secs",
            "180",
        ],
    )
    .await;
    assert!(
        share_out.status.success(),
        "share failed: stdout={} stderr={}",
        String::from_utf8_lossy(&share_out.stdout),
        String::from_utf8_lossy(&share_out.stderr)
    );
    let share_doc: Value = serde_json::from_slice(&share_out.stdout).unwrap();
    assert_eq!(share_doc["ok"], json!(true));
    let shared_manual = share_doc["manual_code"].as_str().expect("manual_code");
    let shared_qr = share_doc["qr_payload"].as_str().expect("qr_payload");
    assert!(shared_qr.starts_with("MT:"));
    assert!(sim.window_open());
    // Both returned pairing codes parse cleanly via totem-matter and match passcodes.
    let parsed_m = OnboardingPayload::parse(shared_manual).expect("manual code valid");
    let parsed_q = OnboardingPayload::parse(shared_qr).expect("qr payload valid");
    assert_eq!(parsed_m.passcode(), parsed_q.passcode());

    // Also verify human `totem matter share` output renders cleanly.
    let share_human = run_online(
        &scratch,
        &url,
        &owner_token,
        &["matter", "share", &node_str],
    )
    .await;
    assert!(share_human.status.success());
    let share_human_text = String::from_utf8_lossy(&share_human.stdout);
    assert!(share_human_text.contains("Pairing code"), "{share_human_text}");
    assert!(share_human_text.contains("Apple Home"), "{share_human_text}");

    // 6. `totem matter remove <node_id>` without `--yes` fails closed (exit 2).
    let rem_no_yes = run_online(
        &scratch,
        &url,
        &owner_token,
        &["--json", "matter", "remove", &node_str],
    )
    .await;
    assert_eq!(rem_no_yes.status.code(), Some(2));
    let rem_no_yes_doc: Value = serde_json::from_slice(&rem_no_yes.stdout).unwrap();
    assert_eq!(rem_no_yes_doc["error"]["code"], json!("confirm_remove"));
    assert!(sim.is_commissioned(), "remove without --yes must not remove");

    // 7. `totem matter remove <node_id> --yes` removes fabric and local node state.
    let rem_yes = run_online(
        &scratch,
        &url,
        &owner_token,
        &["--json", "matter", "remove", &node_str, "--yes"],
    )
    .await;
    assert!(
        rem_yes.status.success(),
        "remove failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rem_yes.stdout),
        String::from_utf8_lossy(&rem_yes.stderr)
    );
    let rem_doc: Value = serde_json::from_slice(&rem_yes.stdout).unwrap();
    assert_eq!(rem_doc["ok"], json!(true));
    assert_eq!(rem_doc["removed"], json!(true));
    assert!(!sim.is_commissioned());

    // Subsequent list is empty.
    let list_after = run_online(&scratch, &url, &owner_token, &["--json", "matter", "list"]).await;
    assert!(list_after.status.success());
    let list_after_doc: Value = serde_json::from_slice(&list_after.stdout).unwrap();
    assert_eq!(list_after_doc["nodes"], json!([]));

    supervisor.shutdown_all();
}