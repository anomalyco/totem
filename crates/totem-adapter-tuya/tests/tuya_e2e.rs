//! Simulated end-to-end tests for `totem-adapter-tuya`.
//!
//! Each test boots the real adapter on `totem-adapter-sdk`'s [`TestHarness`] against an in-process
//! device that speaks one of the three local revisions byte for byte:
//!
//! 1. a **protocol 3.3** device: legacy frames, CRC-32, AES-128-ECB under the local key;
//! 2. a **protocol 3.4** device: the same framing with HMAC-SHA256 and a negotiated session key;
//! 3. a **protocol 3.5** device: modern frames, AES-GCM, and the same three-message negotiation.
//!
//! The device verifies the client's negotiation proof, derives the same session key, and seals
//! every reply the way a real device does — including the clear return code of a legacy frame and
//! the encrypted return code of a protocol 3.5 frame. The tests assert the whole path: the Totem
//! Things that get mounted, the Facts that get emitted, the wire documents a Totem Request
//! produces, and the correlated Response a caller receives. Nothing here reaches the network
//! beyond loopback.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_adapter_sdk::schemas;
use totem_adapter_sdk::totem_core::{EventKind, PrincipalId, SchemaName};
use totem_adapter_sdk::TestHarness;
use totem_adapter_tuya::{
    aes, build_tuya_adapter_with_vault, command, frame, session, DpBinding, DpField, DpMap,
    DpScale, Integrity, NegotiationIntegrity, SessionKeys, TotemSurface, TuyaConfig, TuyaVersion,
};
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};

/// The device's local key, as the vault holds it.
const LOCAL_KEY_HEX: &str = "0123456789abcdef0123456789abcdef";

fn local_key() -> [u8; 16] {
    session::parse_local_key(LOCAL_KEY_HEX).expect("the test key parses")
}

struct DeviceState {
    dps: Mutex<Map<String, Value>>,
    documents: Mutex<Vec<Value>>,
    heartbeats: Mutex<usize>,
}

impl DeviceState {
    fn new() -> Self {
        let mut dps = Map::new();
        dps.insert("1".to_string(), json!(true));
        dps.insert("18".to_string(), json!(304));
        Self {
            dps: Mutex::new(dps),
            documents: Mutex::new(Vec::new()),
            heartbeats: Mutex::new(0),
        }
    }

    fn status(&self) -> Value {
        json!({
            "devId": "simdevice",
            "dps": Value::Object(self.dps.lock().expect("dps lock").clone()),
        })
    }

    fn apply(&self, document: &Value) {
        let Some(dps) = document.get("dps").and_then(Value::as_object) else {
            return;
        };
        let mut current = self.dps.lock().expect("dps lock");
        for (key, value) in dps {
            current.insert(key.clone(), value.clone());
        }
    }

    fn documents(&self) -> Vec<Value> {
        self.documents.lock().expect("documents lock").clone()
    }

    fn relay(&self) -> bool {
        self.dps
            .lock()
            .expect("dps lock")
            .get("1")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    fn heartbeat_count(&self) -> usize {
        *self.heartbeats.lock().expect("heartbeats lock")
    }
}

/// A fake Tuya device on loopback.
struct FakeTuya {
    port: u16,
    state: Arc<DeviceState>,
}

impl FakeTuya {
    async fn spawn(version: TuyaVersion) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind the fake device");
        let port = listener.local_addr().expect("local address").port();
        let state = Arc::new(DeviceState::new());

        let task_state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&task_state);
                tokio::spawn(async move { serve(stream, state, version).await });
            }
        });

        Self { port, state }
    }

    fn documents(&self) -> Vec<Value> {
        self.state.documents()
    }

    fn relay(&self) -> bool {
        self.state.relay()
    }

    fn heartbeat_count(&self) -> usize {
        self.state.heartbeat_count()
    }
}

/// Builds a device-to-client frame the way a real device does, return code included.
fn device_frame(
    version: TuyaVersion,
    keys: &SessionKeys,
    sequence: u32,
    command: u32,
    retcode: u32,
    payload: &[u8],
    iv: &[u8; session::IV_LEN],
) -> Vec<u8> {
    match version {
        TuyaVersion::V33 => {
            let ciphertext = aes::ecb_encrypt_padded(&keys.local_key, payload);
            let mut body = Vec::new();
            if !frame::skips_version_header(command) {
                body.extend_from_slice(&version.version_header());
            }
            body.extend_from_slice(&ciphertext);
            frame::encode_legacy(sequence, command, &body, Some(retcode), Integrity::Crc32)
        }
        TuyaVersion::V34 => {
            let session_key = keys.session_key.expect("a negotiated key");
            let mut plaintext = Vec::new();
            if !frame::skips_version_header(command) {
                plaintext.extend_from_slice(&version.version_header());
            }
            plaintext.extend_from_slice(payload);
            let ciphertext = aes::ecb_encrypt_padded(&session_key, &plaintext);
            frame::encode_legacy(
                sequence,
                command,
                &ciphertext,
                Some(retcode),
                Integrity::HmacSha256(&session_key),
            )
        }
        TuyaVersion::V35 => {
            let key = keys.payload_key();
            let mut plaintext = retcode.to_be_bytes().to_vec();
            if !frame::skips_version_header(command) {
                plaintext.extend_from_slice(&version.version_header());
            }
            plaintext.extend_from_slice(payload);
            let body_len = session::IV_LEN + plaintext.len() + aes::GCM_TAG_LEN;
            let aad = frame::modern_aad(sequence, command, body_len);
            let (ciphertext, tag) = aes::gcm_seal(&key, iv, &aad, &plaintext).expect("seal");
            let mut body = iv.to_vec();
            body.extend_from_slice(&ciphertext);
            body.extend_from_slice(&tag);
            frame::encode_modern(sequence, command, &body)
        }
    }
}

/// Builds a negotiation frame the way a device does: sealed under the local key.
fn negotiation_frame(
    version: TuyaVersion,
    local: &[u8; 16],
    sequence: u32,
    command: u32,
    payload: &[u8],
    iv: &[u8; session::IV_LEN],
) -> Vec<u8> {
    match version {
        TuyaVersion::V33 => Vec::new(),
        TuyaVersion::V34 => frame::encode_legacy(
            sequence,
            command,
            &aes::ecb_encrypt_padded(local, payload),
            Some(0),
            Integrity::Crc32,
        ),
        TuyaVersion::V35 => {
            let body_len = session::IV_LEN + payload.len() + aes::GCM_TAG_LEN;
            let aad = frame::modern_aad(sequence, command, body_len);
            let (ciphertext, tag) = aes::gcm_seal(local, iv, &aad, payload).expect("seal");
            let mut body = iv.to_vec();
            body.extend_from_slice(&ciphertext);
            body.extend_from_slice(&tag);
            frame::encode_modern(sequence, command, &body)
        }
    }
}

/// A deterministic per-packet IV, which is enough for a test device.
fn device_iv(sequence: u32) -> [u8; session::IV_LEN] {
    let mut iv = [0u8; session::IV_LEN];
    iv[..4].copy_from_slice(&sequence.to_be_bytes());
    iv[session::IV_LEN - 1] = 0x5a;
    iv
}

async fn serve(stream: TcpStream, state: Arc<DeviceState>, version: TuyaVersion) {
    let mut stream = stream;
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let local = local_key();

    let mut keys = SessionKeys::new(local);
    let mut client_nonce = [0u8; session::NONCE_LEN];
    let mut device_nonce = [0x77u8; session::NONCE_LEN];
    let mut sequence = 100u32;

    loop {
        // Drain every whole frame the buffer already holds.
        loop {
            let envelope = match frame::peek_envelope(&buffer) {
                Ok(Some(envelope)) => envelope,
                Ok(None) => break,
                Err(_) => return,
            };
            if buffer.len() < envelope.total_len {
                break;
            }
            let bytes = buffer[..envelope.total_len].to_vec();
            buffer.drain(..envelope.total_len);
            sequence += 1;
            let iv = device_iv(sequence);

            match envelope.command {
                command::SESS_KEY_NEG_START => {
                    let opened = session::open_negotiation(
                        version,
                        &local,
                        &bytes,
                        NegotiationIntegrity::Crc32,
                    )
                    .expect("the client START opens");
                    if opened.payload.len() != session::NONCE_LEN {
                        return;
                    }
                    client_nonce.copy_from_slice(&opened.payload);

                    let mut payload = device_nonce.to_vec();
                    payload.extend_from_slice(&frame::hmac_sha256(&local, &client_nonce));
                    let reply = negotiation_frame(
                        version,
                        &local,
                        sequence,
                        command::SESS_KEY_NEG_RESP,
                        &payload,
                        &iv,
                    );
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                }
                command::SESS_KEY_NEG_FINISH => {
                    let opened = session::open_negotiation(
                        version,
                        &local,
                        &bytes,
                        NegotiationIntegrity::Crc32,
                    )
                    .expect("the client FINISH opens");
                    if opened.payload != frame::hmac_sha256(&local, &device_nonce) {
                        // The client proved nothing; a real device drops the connection.
                        return;
                    }
                    keys = SessionKeys::with_session_key(
                        local,
                        session::derive_session_key(version, &local, &client_nonce, &device_nonce),
                    );
                    for byte in device_nonce.iter_mut() {
                        *byte = byte.wrapping_add(1);
                    }
                }
                command::HEART_BEAT => {
                    *state.heartbeats.lock().expect("heartbeats lock") += 1;
                    let reply =
                        device_frame(version, &keys, sequence, command::HEART_BEAT, 0, b"", &iv);
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                }
                command::DP_QUERY | command::DP_QUERY_NEW => {
                    let opened = session::open_frame(version, &keys, &bytes, false)
                        .expect("the query opens");
                    let document: Value =
                        serde_json::from_slice(&opened.payload).unwrap_or(Value::Null);
                    state
                        .documents
                        .lock()
                        .expect("documents lock")
                        .push(document);

                    let payload = serde_json::to_vec(&state.status()).expect("status document");
                    let reply =
                        device_frame(version, &keys, sequence, envelope.command, 0, &payload, &iv);
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                }
                command::CONTROL | command::CONTROL_NEW => {
                    let opened = session::open_frame(version, &keys, &bytes, false)
                        .expect("the control document opens");
                    let document: Value =
                        serde_json::from_slice(&opened.payload).unwrap_or(Value::Null);
                    state
                        .documents
                        .lock()
                        .expect("documents lock")
                        .push(document.clone());
                    state.apply(&document);

                    let payload = serde_json::to_vec(&state.status()).expect("status document");
                    let reply =
                        device_frame(version, &keys, sequence, envelope.command, 0, &payload, &iv);
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }

        let read = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn sim_map() -> DpMap {
    DpMap::new(vec![
        DpBinding {
            dp: 1,
            surface: TotemSurface::Switch,
            field: None,
            channel: 0,
            scale: None,
            invert: false,
        },
        DpBinding {
            dp: 18,
            surface: TotemSurface::Power,
            field: Some(DpField::Watts),
            channel: 0,
            scale: Some(DpScale::Scaled { divisor: 10.0 }),
            invert: false,
        },
    ])
    .expect("a valid mapping")
}

fn sim_vault() -> Arc<VaultStore> {
    let vault = VaultStore::in_memory();
    let principal = PrincipalId::new("/adapters/tuya-sim").expect("a valid principal");
    vault
        .put(SecretEntry::new(
            principal,
            "tuya-sim-key",
            Vec::new(),
            SecretKind::RadioKey {
                protocol: "tuya-local".to_string(),
            },
            SecretValue::from_utf8(LOCAL_KEY_HEX),
            None,
        ))
        .expect("the local key seals");
    Arc::new(vault)
}

fn sim_config(version: TuyaVersion, port: u16) -> TuyaConfig {
    TuyaConfig::new(version, "127.0.0.1", "secret://tuya-sim-key", sim_map())
        .expect("loopback is a LAN host")
        .with_port(port)
        .with_name("tuya-sim")
        .with_owned_prefix("/tuya-sim")
        .with_device_id("simdevice")
        .expect("a valid device identifier")
        .with_poll_interval(Duration::from_secs(60))
        .with_heartbeat_interval(Duration::ZERO)
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name")
}

#[tokio::test]
async fn a_protocol_3_3_plug_polls_mounts_and_switches() {
    let device = FakeTuya::spawn(TuyaVersion::V33).await;
    let app = build_tuya_adapter_with_vault(sim_config(TuyaVersion::V33, device.port), sim_vault())
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching(
            "/tuya-sim/channel/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact from the first poll");
    assert_eq!(state.payload, json!({ "on": true }));

    let power = harness
        .next_fact_matching(
            "/tuya-sim/channel/0/power",
            schema_name("power@1"),
            Duration::from_secs(5),
        )
        .await
        .expect("a power fact from the first poll");
    assert_eq!(power.payload["watts"], json!(30.4));

    let response = harness
        .request(
            "/tuya-sim/channel/0",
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
            .documents()
            .iter()
            .any(|document| document["dps"] == json!({ "1": false })),
        "the device must have received a relay-off control document"
    );
    assert!(!device.relay(), "the fake relay must have switched off");

    let fact = harness
        .next_fact_matching(
            "/tuya-sim/channel/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact caused by the command");
    assert_eq!(fact.payload, json!({ "on": false }));
    assert!(fact.causality.caused_by.is_some());

    // The device was asked for its data points before anything else.
    assert!(device
        .documents()
        .iter()
        .any(|document| document.get("gwId").is_some() || document.get("devId").is_some()));
}

#[tokio::test]
async fn a_protocol_3_4_plug_negotiates_polls_and_switches() {
    let device = FakeTuya::spawn(TuyaVersion::V34).await;
    let app = build_tuya_adapter_with_vault(sim_config(TuyaVersion::V34, device.port), sim_vault())
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching(
            "/tuya-sim/channel/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact after the session negotiation");
    assert_eq!(state.payload, json!({ "on": true }));

    let response = harness
        .request(
            "/tuya-sim/channel/0",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "on": false }));
    assert!(!device.relay(), "the fake relay must have switched off");
}

#[tokio::test]
async fn a_protocol_3_5_plug_negotiates_polls_and_switches() {
    let device = FakeTuya::spawn(TuyaVersion::V35).await;
    let app = build_tuya_adapter_with_vault(sim_config(TuyaVersion::V35, device.port), sim_vault())
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let state = harness
        .next_fact_matching(
            "/tuya-sim/channel/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("a switch fact after the GCM session negotiation");
    assert_eq!(state.payload, json!({ "on": true }));

    let response = harness
        .request(
            "/tuya-sim/channel/0",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .expect("a correlated response");
    assert_eq!(response.payload, json!({ "on": false }));
    assert!(!device.relay(), "the fake relay must have switched off");
    assert!(
        device.heartbeat_count() > 0,
        "an open connection must be kept alive"
    );
}

#[tokio::test]
async fn a_schema_the_adapter_does_not_project_is_refused_by_the_bus() {
    let device = FakeTuya::spawn(TuyaVersion::V33).await;
    let app = build_tuya_adapter_with_vault(sim_config(TuyaVersion::V33, device.port), sim_vault())
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let _ = harness
        .next_fact_matching(
            "/tuya-sim/channel/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("the first poll");

    // The mapping binds no brightness data point, so this adapter registers no `brightness@1`
    // schema and the bus refuses the request before any handler runs.
    let response = harness
        .request(
            "/tuya-sim/channel/0",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .expect("a correlated rejection");
    assert_eq!(response.schema, SchemaName::request_rejected());
    assert!(
        !device
            .documents()
            .iter()
            .any(|document| document.get("dps").is_some()),
        "a refused request must never reach the device"
    );
}

#[tokio::test]
async fn a_schema_the_channel_does_not_accept_is_refused_by_the_codec() {
    let device = FakeTuya::spawn(TuyaVersion::V33).await;
    let map = DpMap::new(vec![
        DpBinding {
            dp: 1,
            surface: TotemSurface::Switch,
            field: None,
            channel: 0,
            scale: None,
            invert: false,
        },
        DpBinding {
            dp: 2,
            surface: TotemSurface::Outlet,
            field: None,
            channel: 1,
            scale: None,
            invert: false,
        },
    ])
    .expect("a valid mapping");
    let config = TuyaConfig::new(TuyaVersion::V33, "127.0.0.1", "secret://tuya-sim-key", map)
        .expect("loopback is a LAN host")
        .with_port(device.port)
        .with_name("tuya-sim")
        .with_owned_prefix("/tuya-sim")
        .with_poll_interval(Duration::from_secs(60));

    let app = build_tuya_adapter_with_vault(config, sim_vault()).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let _ = harness
        .next_fact_matching(
            "/tuya-sim/channel/0",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("the first poll");

    // `outlet@1` is registered — channel 1 has one — but channel 0 does not accept it.
    let response = harness
        .request(
            "/tuya-sim/channel/0",
            schema_name("outlet@1"),
            json!({ "on": true }),
        )
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("unsupported_schema"));
    assert!(
        !device
            .documents()
            .iter()
            .any(|document| document.get("dps").is_some()),
        "a refused command must never reach the device"
    );
}

#[tokio::test]
async fn a_device_that_is_offline_does_not_stop_the_adapter_from_starting() {
    // Nothing listens on this port, so the first poll fails and the adapter stays ready.
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("reserve a port");
    let port = listener.local_addr().expect("local address").port();
    drop(listener);

    let app = build_tuya_adapter_with_vault(sim_config(TuyaVersion::V33, port), sim_vault())
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");
}

/// Whether a device is listed at `path` on the harness's hub.
fn listed(harness: &TestHarness, path: &str) -> bool {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a path");
    harness.bus().paths().resolve(&path).is_some()
}

#[tokio::test]
async fn an_entered_plug_is_listed_before_it_answers_and_refuses_a_command_in_words() {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("reserve a port");
    let port = listener.local_addr().expect("local address").port();
    drop(listener);

    let app = build_tuya_adapter_with_vault(sim_config(TuyaVersion::V33, port), sim_vault())
        .expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    assert!(listed(&harness, "/tuya-sim/channel/0"), "the plug entered is listed before it answers");
    let response = harness
        .request("/tuya-sim/channel/0", schemas::switch(), json!({ "on": true }))
        .await
        .expect("a correlated error response");
    assert_eq!(response.schema, schemas::adapter_error());
    assert_eq!(response.payload["code"], json!("not_connected"), "{}", response.payload);
}

#[tokio::test]
async fn a_device_that_does_not_report_what_it_was_set_up_with_says_so_in_its_status() {
    let device = FakeTuya::spawn(TuyaVersion::V33).await;
    let map = DpMap::new(vec![
        DpBinding { dp: 1, surface: TotemSurface::Switch, field: None, channel: 0, scale: None, invert: false },
        DpBinding { dp: 9, surface: TotemSurface::Switch, field: None, channel: 1, scale: None, invert: false },
    ])
    .expect("a valid mapping");
    let config = TuyaConfig::new(TuyaVersion::V33, "127.0.0.1", "secret://tuya-sim-key", map)
        .expect("loopback is a LAN host")
        .with_port(device.port)
        .with_name("tuya-sim")
        .with_owned_prefix("/tuya-sim")
        .with_device_id("simdevice")
        .expect("a valid device identifier")
        .with_poll_interval(Duration::from_secs(60))
        .with_heartbeat_interval(Duration::ZERO);
    let app = build_tuya_adapter_with_vault(config, sim_vault()).expect("build the adapter");
    let harness = TestHarness::new();
    let _handle = harness.mount_app(app).await.expect("mount the adapter");

    let health = harness
        .next_fact_matching("/tuya-sim/connection", SchemaName::adapter_health(), Duration::from_secs(5))
        .await
        .expect("a status after the first poll");
    assert_eq!(health.payload["status"], json!("degraded"), "{}", health.payload);
    assert_eq!(
        health.payload["reason"],
        json!("It answered, but does not report data point 9 it was set up with, so its controls cannot work: check that the device ID is this device's")
    );
}
