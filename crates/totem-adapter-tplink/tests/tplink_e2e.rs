//! Simulated end-to-end tests for `totem-adapter-tplink`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an in-process
//! device that speaks one of the two local protocols byte for byte:
//!
//! 1. a fake **Kasa** device over TCP (length-prefixed XOR frames) and over UDP (headerless
//!    datagrams), and
//! 2. a fake **KLAP v2** device over HTTP, which performs the real SHA-256 handshake, verifies the
//!    client's proof and seals every reply with the session's AES-128-CBC key and SHA-256
//!    signature.
//!
//! The tests assert the whole path: discovery of the device's surfaces, the Totem Things that get
//! mounted, the Facts that get emitted, the wire documents a Totem Request produces, and the
//! correlated Response a caller receives. Nothing here reaches the network beyond loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{EventKind, SchemaName};
use totem_adapter_sdk::TestHarness;
use totem_adapter_tplink::{build_tplink_adapter, klap, xor, KlapCredentials, TplinkConfig};

/// Which legacy device the fake Kasa server pretends to be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KasaKind {
    /// A single-relay plug with an energy meter.
    Plug,
    /// A two-outlet strip with an energy meter.
    Strip,
}

struct FakeKasaState {
    kind: KasaKind,
    relay: Mutex<bool>,
    children: Mutex<Vec<(String, bool)>>,
    commands: Mutex<Vec<Value>>,
}

impl FakeKasaState {
    fn sysinfo(&self) -> Value {
        match self.kind {
            KasaKind::Plug => json!({
                "deviceId": "8006SIM",
                "model": "HS110",
                "type": "IOT.SMARTPLUGSWITCH",
                "relay_state": i64::from(*self.relay.lock().expect("relay lock")),
                "feature": "ENE",
                "err_code": 0
            }),
            KasaKind::Strip => {
                let children: Vec<Value> = self
                    .children
                    .lock()
                    .expect("children lock")
                    .iter()
                    .map(|(id, on)| {
                        json!({ "id": id, "alias": format!("Outlet {id}"), "state": i64::from(*on) })
                    })
                    .collect();
                json!({
                    "deviceId": "8006STRIP",
                    "model": "HS300",
                    "type": "IOT.SMARTPLUGSWITCH",
                    "feature": "ENE",
                    "children": children,
                    "err_code": 0
                })
            }
        }
    }

    fn reply(&self, document: &Value) -> Value {
        if document
            .get("system")
            .and_then(|system| system.get("get_sysinfo"))
            .is_some()
        {
            return json!({ "system": { "get_sysinfo": self.sysinfo() } });
        }

        if let Some(relay) = document
            .get("system")
            .and_then(|system| system.get("set_relay_state"))
        {
            let on = relay.get("state").and_then(Value::as_i64).unwrap_or(0) != 0;
            let child = document
                .get("context")
                .and_then(|context| context.get("child_ids"))
                .and_then(Value::as_array)
                .and_then(|ids| ids.first())
                .and_then(Value::as_str)
                .map(str::to_string);
            match child {
                Some(id) => {
                    let mut children = self.children.lock().expect("children lock");
                    for (child_id, state) in children.iter_mut() {
                        if *child_id == id {
                            *state = on;
                        }
                    }
                }
                None => *self.relay.lock().expect("relay lock") = on,
            }
            return json!({ "system": { "set_relay_state": { "err_code": 0 } } });
        }

        if document
            .get("emeter")
            .and_then(|emeter| emeter.get("get_realtime"))
            .is_some()
        {
            return json!({
                "emeter": { "get_realtime": {
                    "power": 30.4, "voltage": 121.5, "current": 0.25, "total": 0.02, "err_code": 0
                } }
            });
        }

        json!({ "system": { "err_code": -1 } })
    }
}

/// A fake legacy Kasa device on loopback.
#[derive(Clone)]
struct FakeKasa {
    port: u16,
    state: Arc<FakeKasaState>,
}

impl FakeKasa {
    async fn spawn(kind: KasaKind) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake device");
        let port = listener.local_addr().expect("local address").port();
        let state = Arc::new(FakeKasaState {
            kind,
            relay: Mutex::new(true),
            children: Mutex::new(vec![
                ("8006A1".to_string(), true),
                ("8006A2".to_string(), false),
            ]),
            commands: Mutex::new(Vec::new()),
        });

        let task_state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = Arc::clone(&task_state);
                tokio::spawn(async move { serve_kasa(&mut stream, state).await });
            }
        });

        Self { port, state }
    }

    fn commands(&self) -> Vec<Value> {
        self.state.commands.lock().expect("commands lock").clone()
    }

    fn relay(&self) -> bool {
        *self.state.relay.lock().expect("relay lock")
    }

    fn child(&self, id: &str) -> bool {
        self.state
            .children
            .lock()
            .expect("children lock")
            .iter()
            .find(|(child_id, _)| child_id == id)
            .map(|(_, on)| *on)
            .expect("known child")
    }
}

async fn read_exact_bytes(stream: &mut TcpStream, len: usize) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; len];
    stream.read_exact(&mut buffer).await.ok()?;
    Some(buffer)
}

async fn serve_kasa(stream: &mut TcpStream, state: Arc<FakeKasaState>) {
    let Some(header) = read_exact_bytes(stream, xor::FRAME_HEADER_LEN).await else {
        return;
    };
    let declared = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let Some(body) = read_exact_bytes(stream, declared).await else {
        return;
    };
    let plaintext = xor::xor_decode(&body);
    let document: Value = serde_json::from_slice(&plaintext).unwrap_or(Value::Null);
    state
        .commands
        .lock()
        .expect("commands lock")
        .push(document.clone());

    let reply = state.reply(&document);
    let Ok(frame) = xor::encode_tcp_frame(reply.to_string().as_bytes()) else {
        return;
    };
    let _ = stream.write_all(&frame).await;
    let _ = stream.flush().await;
}

/// A fake legacy Kasa device answering over UDP.
struct FakeKasaUdp {
    port: u16,
    state: Arc<FakeKasaState>,
}

impl FakeKasaUdp {
    async fn spawn() -> Self {
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake UDP device");
        let port = socket.local_addr().expect("local address").port();
        let state = Arc::new(FakeKasaState {
            kind: KasaKind::Plug,
            relay: Mutex::new(true),
            children: Mutex::new(Vec::new()),
            commands: Mutex::new(Vec::new()),
        });

        let task_state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; xor::MAX_FRAME_BYTES];
            while let Ok((read, source)) = socket.recv_from(&mut buffer).await {
                let plaintext = xor::xor_decode(&buffer[..read]);
                let document: Value = serde_json::from_slice(&plaintext).unwrap_or(Value::Null);
                task_state
                    .commands
                    .lock()
                    .expect("commands lock")
                    .push(document.clone());
                let reply = task_state.reply(&document);
                let datagram = xor::encode_udp_datagram(reply.to_string().as_bytes());
                let _ = socket.send_to(&datagram, source).await;
            }
        });

        Self { port, state }
    }

    fn relay(&self) -> bool {
        *self.state.relay.lock().expect("relay lock")
    }
}

struct FakeKlapState {
    username: String,
    password: String,
    relay: Mutex<bool>,
    commands: Mutex<Vec<Value>>,
}

impl FakeKlapState {
    fn reply(&self, document: &Value) -> Value {
        match document.get("method").and_then(Value::as_str).unwrap_or("") {
            "get_device_info" => json!({
                "error_code": 0,
                "result": {
                    "device_id": "8022SIM",
                    "model": "P110",
                    "type": "SMART.TAPOPLUG",
                    "device_on": *self.relay.lock().expect("relay lock"),
                    "on_time": 10
                }
            }),
            "set_device_info" => {
                if let Some(on) = document
                    .get("params")
                    .and_then(|params| params.get("device_on"))
                    .and_then(Value::as_bool)
                {
                    *self.relay.lock().expect("relay lock") = on;
                }
                json!({ "error_code": 0, "result": {} })
            }
            "get_energy_usage" => json!({
                "error_code": 0,
                "result": {
                    "current_power": 3129,
                    "voltage_mv": 121_500,
                    "current_ma": 250,
                    "today_energy": 5
                }
            }),
            _ => json!({ "error_code": -1003 }),
        }
    }
}

/// A fake KLAP v2 device on loopback.
struct FakeKlap {
    port: u16,
    state: Arc<FakeKlapState>,
}

impl FakeKlap {
    async fn spawn(username: &str, password: &str) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake KLAP device");
        let port = listener.local_addr().expect("local address").port();
        let state = Arc::new(FakeKlapState {
            username: username.to_string(),
            password: password.to_string(),
            relay: Mutex::new(true),
            commands: Mutex::new(Vec::new()),
        });

        let task_state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = Arc::clone(&task_state);
                tokio::spawn(async move { serve_klap(&mut stream, state).await });
            }
        });

        Self { port, state }
    }

    fn commands(&self) -> Vec<Value> {
        self.state.commands.lock().expect("commands lock").clone()
    }

    fn relay(&self) -> bool {
        *self.state.relay.lock().expect("relay lock")
    }
}

struct TestRequest {
    target: String,
    body: Vec<u8>,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_http_request(stream: &mut TcpStream) -> Option<TestRequest> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = find_subslice(&buffer, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).to_string();
            let mut lines = head.split("\r\n");
            let request_line = lines.next()?;
            let target = request_line.split_whitespace().nth(1)?.to_string();
            let mut length = 0usize;
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().ok()?;
                    }
                }
            }
            let body_start = end + 4;
            while buffer.len() < body_start + length {
                let read = stream.read(&mut chunk).await.ok()?;
                if read == 0 {
                    return None;
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            return Some(TestRequest {
                target,
                body: buffer[body_start..body_start + length].to_vec(),
            });
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!("HTTP/1.1 {status} OK\r\nContent-Length: {}\r\n", body.len());
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn serve_klap(stream: &mut TcpStream, state: Arc<FakeKlapState>) {
    let auth = klap::auth_hash_v2(&state.username, &state.password);
    let remote_seed = [2u8; klap::SEED_LEN];
    let mut local_seed = [0u8; klap::SEED_LEN];

    while let Some(request) = read_http_request(stream).await {
        match request.target.as_str() {
            "/app/handshake1" => {
                if request.body.len() != klap::SEED_LEN {
                    write_http_response(stream, 400, &[], &[]).await;
                    return;
                }
                local_seed.copy_from_slice(&request.body);
                let hash = klap::sha256_parts(&[&local_seed, &remote_seed, &auth]);
                let mut body = remote_seed.to_vec();
                body.extend_from_slice(&hash);
                write_http_response(
                    stream,
                    200,
                    &[("Set-Cookie", "TP_SESSIONID=simsession; Path=/")],
                    &body,
                )
                .await;
            }
            "/app/handshake2" => {
                let expected = klap::handshake2_body(&local_seed, &remote_seed, &auth);
                let status = if request.body == expected { 200 } else { 403 };
                write_http_response(stream, status, &[], &[]).await;
                if status != 200 {
                    return;
                }
            }
            target if target.starts_with("/app/request") => {
                let Some(seq) = target
                    .rsplit_once("seq=")
                    .and_then(|(_, raw)| raw.parse::<i32>().ok())
                else {
                    write_http_response(stream, 400, &[], &[]).await;
                    return;
                };
                let session = klap::KlapSession::derive(&local_seed, &remote_seed, &auth);
                let Ok(plaintext) = session.open_response(seq, &request.body) else {
                    write_http_response(stream, 403, &[], &[]).await;
                    return;
                };
                let document: Value = serde_json::from_slice(&plaintext).unwrap_or(Value::Null);
                state
                    .commands
                    .lock()
                    .expect("commands lock")
                    .push(document.clone());

                let reply = state.reply(&document);
                let mut server_session =
                    klap::KlapSession::derive(&local_seed, &remote_seed, &auth);
                let (reply_seq, sealed) = server_session.seal_request(reply.to_string().as_bytes());
                assert_eq!(
                    reply_seq, seq,
                    "the device and the client must agree on seq"
                );
                write_http_response(stream, 200, &[], &sealed).await;
            }
            _ => write_http_response(stream, 404, &[], &[]).await,
        }
    }
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name")
}

fn sim_config(port: u16) -> TplinkConfig {
    TplinkConfig::kasa("127.0.0.1")
        .expect("loopback is a LAN host")
        .with_port(port)
        .with_name("tplink-sim")
        .with_owned_prefix("/tplink-sim")
        .with_poll_interval(Duration::from_secs(60))
}

#[tokio::test]
async fn a_kasa_plug_polls_mounts_and_switches_over_tcp() {
    let device = FakeKasa::spawn(KasaKind::Plug).await;
    let app = build_tplink_adapter(sim_config(device.port)).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching(
            "/tplink-sim/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact from the first poll");
    assert_eq!(state.payload, json!({ "on": true }));

    let power = harness
        .next_fact_matching(
            "/tplink-sim/switch/0/power",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a power fact from the first poll");
    assert_eq!(power.payload["watts"], json!(30.4));
    assert_eq!(power.payload["volts"], json!(121.5));
    assert_eq!(power.payload["amps"], json!(0.25));

    let response = harness
        .request(
            "/tplink-sim/switch/0",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schemas::switch());
    assert_eq!(response.payload, json!({ "on": false }));

    assert!(
        device
            .commands()
            .iter()
            .any(|document| document["system"]["set_relay_state"]["state"] == json!(0)),
        "the device must have received a relay-off command"
    );
    assert!(!device.relay(), "the fake relay must have switched off");

    let fact = harness
        .next_fact_matching(
            "/tplink-sim/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact caused by the command");
    assert_eq!(fact.payload, json!({ "on": false }));
    assert!(fact.causality.caused_by.is_some());
}

#[tokio::test]
async fn a_kasa_strip_mounts_one_thing_per_outlet_and_targets_the_child() {
    let device = FakeKasa::spawn(KasaKind::Strip).await;
    let app = build_tplink_adapter(sim_config(device.port)).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let first = harness
        .next_fact_matching(
            "/tplink-sim/outlet/0",
            schema_name("outlet@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("the first outlet fact");
    assert_eq!(first.payload, json!({ "on": true }));

    let second = harness
        .next_fact_matching(
            "/tplink-sim/outlet/1",
            schema_name("outlet@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("the second outlet fact");
    assert_eq!(second.payload, json!({ "on": false }));

    let response = harness
        .request(
            "/tplink-sim/outlet/1",
            schema_name("outlet@1"),
            json!({ "on": true }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "on": true }));

    let commands = device.commands();
    let targeted = commands
        .iter()
        .find(|document| document.get("context").is_some())
        .expect("a child-targeted command");
    assert_eq!(targeted["context"]["child_ids"], json!(["8006A2"]));
    assert_eq!(targeted["system"]["set_relay_state"]["state"], json!(1));
    assert!(device.child("8006A2"), "the second outlet must be on");
    assert!(device.child("8006A1"), "the first outlet must be untouched");
}

#[tokio::test]
async fn a_kasa_plug_polls_and_switches_over_udp() {
    let device = FakeKasaUdp::spawn().await;
    let config = sim_config(device.port).with_kasa_udp();
    let app = build_tplink_adapter(config).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching(
            "/tplink-sim/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact from the first UDP poll");
    assert_eq!(state.payload, json!({ "on": true }));

    let response = harness
        .request(
            "/tplink-sim/switch/0",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "on": false }));
    assert!(!device.relay(), "the fake relay must have switched off");
}

#[tokio::test]
async fn a_klap_plug_handshakes_polls_and_switches() {
    let device = FakeKlap::spawn("owner@example.test", "correct horse").await;
    let config = TplinkConfig::klap("127.0.0.1")
        .expect("loopback is a LAN host")
        .with_port(device.port)
        .with_name("tplink-sim")
        .with_owned_prefix("/tplink-sim")
        .with_poll_interval(Duration::from_secs(60))
        .with_credentials(KlapCredentials {
            username: "owner@example.test".to_string(),
            password: "correct horse".to_string(),
        });
    let app = build_tplink_adapter(config).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching(
            "/tplink-sim/switch/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact from the first KLAP poll");
    assert_eq!(state.payload, json!({ "on": true }));

    let power = harness
        .next_fact_matching(
            "/tplink-sim/switch/0/power",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a power fact from the first KLAP poll");
    // 3129 milliwatts is 3.129 watts.
    assert_eq!(power.payload["watts"], json!(3.129));
    assert_eq!(power.payload["volts"], json!(121.5));

    let response = harness
        .request(
            "/tplink-sim/switch/0",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "on": false }));
    assert!(
        !device.relay(),
        "the fake KLAP relay must have switched off"
    );

    let commands = device.commands();
    assert!(
        commands
            .iter()
            .any(|document| document["method"] == json!("get_device_info")),
        "the device must have been asked for its state"
    );
    assert!(
        commands
            .iter()
            .any(|document| document["method"] == json!("set_device_info")
                && document["params"]["device_on"] == json!(false)),
        "the device must have received a device_on=false command"
    );
}

#[tokio::test]
async fn a_schema_the_channel_does_not_accept_is_refused() {
    let device = FakeKasa::spawn(KasaKind::Plug).await;
    let app = build_tplink_adapter(sim_config(device.port)).expect("build the adapter");

    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let response = harness
        .request(
            "/tplink-sim/switch/0",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("unsupported_schema"));
    assert!(
        !device
            .commands()
            .iter()
            .any(|document| document.get("smartlife.iot.dimmer").is_some()),
        "a refused command must never reach the device"
    );
}
