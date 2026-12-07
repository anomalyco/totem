//! End-to-end tests for the four plugin scaling capabilities:
//! 1. Loopback framed TCP device (Yeelight-style JSON-over-TCP) driven by a ~35-line
//!    PsychoScript pure codec (plus `length_u32_be` framing proof).
//! 2. Loopback SSE (and WebSocket) host-owned push streams with Vault `secret://` headers,
//!    instant motion + two identical stateless `button` presses (never deduplicated!), and
//!    urgent commands jumping ahead cleanly.
//! 3. Declarative `[discovery] mdns` endpoint injection (`on_discovered_endpoint(ip, port)`)
//!    accepting local IP and rejecting public IP `8.8.8.8`, metadata `169.254.169.254`, and
//!    undeclared ports.

mod hub;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::routing::get;
use axum::{Json, Router};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use totem_adapter_vault::{EgressBroker, SecretEntry, SecretKind, SecretValue, VaultStore};
use totem_core::PrincipalId;
use totem_plugin_host::engine::{PluginAdapter, Target};
use totem_plugin_host::kv::MemoryKv;
use totem_plugin_host::manifest::{Derived, PluginManifest, TcpFraming};
use totem_plugin_host::psychoscript::PsychoScriptCodec;
use totem_plugin_host::push::ws_accept_key;
use totem_plugin_host::tcp::{TcpError, TcpLanBroker, TcpLanPolicy};
use totem_plugin_host::transport::HostTransport;

const WAIT: Duration = Duration::from_secs(5);

// -----------------------------------------------------------------------------
// 1. Loopback TCP framed device E2E (Yeelight-style JSON-over-TCP + PsychoScript)
// -----------------------------------------------------------------------------

const YEELIGHT_CODEC_JS: &str = r#"
function identify(reply) {
  const m = reply.json();
  return [{ id: m.id_str, profile: "bulb", name: m.name }];
}
function poll(dev) {
  return { id: 1, method: "get_prop", params: ["power", "bright", "scene", "rate"] };
}
function decodeState(dev, reply) {
  const m = reply.json();
  if (!Array.isArray(m.result) || m.result.length < 4) return {};
  return {
    switch: { on: m.result[0] === "on" },
    brightness: { level: Number(m.result[1]) / 100 },
    select: { option: String(m.result[2]) },
    number: { value: Number(m.result[3]) },
  };
}
function encodeCommand(dev, cmd) {
  if (cmd.trait === "switch") {
    return { id: 2, method: "set_power", params: [cmd.payload.on ? "on" : "off"] };
  }
  if (cmd.trait === "brightness") {
    return { id: 3, method: "set_bright", params: [Math.round(cmd.payload.level * 100)] };
  }
  if (cmd.trait === "select") {
    return { id: 4, method: "set_scene", params: [String(cmd.payload.option)] };
  }
  if (cmd.trait === "number") {
    return { id: 5, method: "set_rate", params: [Number(cmd.payload.value)] };
  }
  return null;
}
"#;

#[derive(Debug)]
struct FakeYeelight {
    power: bool,
    bright: u32,
    scene: String,
    rate: f64,
}

async fn spawn_yeelight_tcp_server(state: Arc<Mutex<FakeYeelight>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let req: Value = match serde_json::from_str(line.trim()) {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    let method = req["method"].as_str().unwrap_or_default();
                    let id = req["id"].as_u64().unwrap_or(1);
                    let reply = {
                        let mut s = state.lock();
                        match method {
                            "identify" => json!({
                                "id_str": "yee-0x01",
                                "name": "Desk Strip"
                            }),
                            "get_prop" => json!({
                                "id": id,
                                "result": [
                                    if s.power { "on" } else { "off" },
                                    s.bright.to_string(),
                                    s.scene,
                                    s.rate
                                ]
                            }),
                            "set_power" => {
                                s.power = req["params"][0].as_str() == Some("on");
                                json!({ "id": id, "result": ["ok"] })
                            }
                            "set_bright" => {
                                if let Some(b) = req["params"][0].as_u64() {
                                    s.bright = b as u32;
                                }
                                json!({ "id": id, "result": ["ok"] })
                            }
                            "set_scene" => {
                                if let Some(sc) = req["params"][0].as_str() {
                                    s.scene = sc.to_string();
                                }
                                json!({ "id": id, "result": ["ok"] })
                            }
                            "set_rate" => {
                                if let Some(r) = req["params"][0].as_f64() {
                                    s.rate = r;
                                }
                                json!({ "id": id, "result": ["ok"] })
                            }
                            _ => json!({ "id": id, "error": "unknown" }),
                        }
                    };
                    let wire = format!("{reply}\r\n");
                    if reader.get_mut().write_all(wire.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_framed_yeelight_psychoscript_codec_e2e() {
    let state = Arc::new(Mutex::new(FakeYeelight {
        power: false,
        bright: 40,
        scene: "warm".to_string(),
        rate: 5.0,
    }));
    let port = spawn_yeelight_tcp_server(Arc::clone(&state)).await;

    let manifest_toml = format!(
        r#"
id = "yeelight"
name = "Yeelight"
category = "lights"
summary = "Newline JSON-over-TCP bulb"

[tcp]
port = {port}
framing = "newline"

[discovery]
probe = '{{"id":0,"method":"identify"}}'
targets = "lights"

[poll]
every_secs = 15

[profiles]
bulb = ["switch", "brightness", "select", "number"]
"#
    );
    let derived = PluginManifest::parse(&manifest_toml)
        .unwrap()
        .derive_with_lan_ranges(&["127.0.0.0/8"])
        .unwrap();
    let codec = Arc::new(PsychoScriptCodec::compile(YEELIGHT_CODEC_JS, &derived).unwrap());
    let policy = TcpLanPolicy::from_derived(&derived).unwrap();

    // Strict IP-literal-only + range enforcement before any socket opens
    assert!(matches!(
        policy.check_target("yeelight.local", port),
        Err(TcpError::NotAnAddress(_))
    ));
    assert!(matches!(
        policy.check_target("8.8.8.8", port),
        Err(TcpError::OutsideRanges(_))
    ));
    assert!(matches!(
        policy.check_target("127.0.0.1", port.saturating_add(1)),
        Err(TcpError::PortNotDeclared(_))
    ));

    let broker = Arc::new(TcpLanBroker::new(policy));
    let transport = Arc::new(HostTransport::tcp(broker));
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        codec,
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Desk Strip", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();

    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    // Tick 1: TCP discovery probe
    ticks.tick().await;
    let name = harness
        .next_fact_matching("/yeelight/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.path.as_str(), "/yeelight/yee-0x01");

    // Tick 2: TCP poll reads switch, brightness, select, number
    ticks.tick().await;
    let sw = harness
        .next_fact_matching("/yeelight/yee-0x01", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(sw.payload, json!({ "on": false }));
    let sel = harness
        .next_fact_matching("/yeelight/yee-0x01", hub::schema("select@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(sel.payload, json!({ "option": "warm" }));
    let num = harness
        .next_fact_matching("/yeelight/yee-0x01", hub::schema("number@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(num.payload, json!({ "value": 5 }));

    // Commands over TCP with confirm-after-write
    let on = harness
        .request(
            "/yeelight/yee-0x01",
            hub::schema("switch@1"),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(on.payload, json!({ "on": true }));
    assert!(state.lock().power);

    let bright = harness
        .request(
            "/yeelight/yee-0x01",
            hub::schema("brightness@1"),
            json!({ "level": 0.75 }),
        )
        .await
        .unwrap();
    assert_eq!(bright.payload, json!({ "level": 0.75 }));
    assert_eq!(state.lock().bright, 75);

    let scene = harness
        .request(
            "/yeelight/yee-0x01",
            hub::schema("select@1"),
            json!({ "option": "night" }),
        )
        .await
        .unwrap();
    assert_eq!(scene.payload, json!({ "option": "night" }));
    assert_eq!(state.lock().scene, "night");

    let rate = harness
        .request(
            "/yeelight/yee-0x01",
            hub::schema("number@1"),
            json!({ "value": 12.0 }),
        )
        .await
        .unwrap();
    assert_eq!(rate.payload, json!({ "value": 12 }));
    assert_eq!(state.lock().rate, 12.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_length_u32_be_framing_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut hdr = [0u8; 4];
            if stream.read_exact(&mut hdr).await.is_ok() {
                let len = u32::from_be_bytes(hdr) as usize;
                let mut body = vec![0u8; len];
                if stream.read_exact(&mut body).await.is_ok() {
                    body.reverse();
                    let reply_hdr = (body.len() as u32).to_be_bytes();
                    let _ = stream.write_all(&reply_hdr).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });
    let policy = TcpLanPolicy::new(
        vec!["127.0.0.0/8".to_string()],
        vec![port],
        TcpFraming::LengthU32Be,
    )
    .unwrap();
    let broker = TcpLanBroker::new(policy);
    let reply = broker
        .request("127.0.0.1", port, &[0xDE, 0xAD, 0xBE, 0xEF], WAIT)
        .await
        .unwrap();
    assert_eq!(reply, vec![0xEF, 0xBE, 0xAD, 0xDE]);
}

// -----------------------------------------------------------------------------
// 2. Loopback SSE & WebSocket push streams E2E (Vault headers + button non-dedup)
// -----------------------------------------------------------------------------

const PUSH_SECRET: &str = "vault-push-secret-token";

const SSE_CODEC_JS: &str = r#"
function identify(reply) {
  const info = reply.json();
  return [{ id: info.id, profile: "sensor", name: info.name }];
}
function poll(dev) {
  return "/state";
}
function decodeState(dev, reply) {
  const s = reply.json();
  return { switch: { on: !!s.on } };
}
function decodeEvent(dev, frame) {
  const ev = frame.json();
  const out = {};
  if (ev.motion !== undefined) out.motion = { detected: !!ev.motion };
  if (ev.press !== undefined) out.button = { press: String(ev.press) };
  return out;
}
function encodeCommand(dev, cmd) {
  if (cmd.trait === "switch") {
    return { method: "POST", path: "/switch", body: { on: !!cmd.payload.on } };
  }
  return null;
}
"#;

fn vault_broker(plugin: &str, secret: &str, value: &str) -> Arc<EgressBroker> {
    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            PrincipalId::new(format!("/adapters/{plugin}")).unwrap(),
            secret,
            vec!["127.0.0.1".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(value),
            None,
        ))
        .unwrap();
    Arc::new(EgressBroker::new(store))
}

fn http_transport(derived: &Derived, broker: Arc<EgressBroker>) -> Arc<HostTransport> {
    Arc::new(
        HostTransport::http(
            broker,
            derived.adapter_manifest("0.1.0"),
            derived.egress_options(),
        )
        .with_push_backoff(Duration::from_millis(20), Duration::from_millis(100)),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_push_stream_delivers_motion_two_identical_buttons_and_urgent_command() {
    let (ev_tx, ev_rx) = mpsc::channel::<String>(16);
    let ev_rx = Arc::new(tokio::sync::Mutex::new(Some(ev_rx)));
    let switch_on = Arc::new(AtomicBool::new(false));
    let sse_authed = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let switch_srv = Arc::clone(&switch_on);
    let authed_srv = Arc::clone(&sse_authed);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ev_rx = Arc::clone(&ev_rx);
            let switch_srv = Arc::clone(&switch_srv);
            let authed_srv = Arc::clone(&authed_srv);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut first = String::new();
                if reader.read_line(&mut first).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let lk = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if lk == "content-length" {
                            content_len = val.parse().unwrap_or(0);
                        }
                        headers.push((lk, val));
                    }
                }
                let mut req_body = vec![0u8; content_len];
                if content_len > 0 && reader.read_exact(&mut req_body).await.is_err() {
                    return;
                }
                let ok_secret = headers
                    .iter()
                    .any(|(k, v)| k == "x-api-key" && v == PUSH_SECRET);
                if !ok_secret {
                    let _ = reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                let send_json = |s: &str| {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{s}",
                        s.len()
                    )
                };
                if first.starts_with("GET /info ") {
                    let resp = send_json(r#"{"id":"hall-panel","name":"Hall Panel"}"#);
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                } else if first.starts_with("GET /state ") {
                    let body = json!({ "on": switch_srv.load(Ordering::SeqCst) }).to_string();
                    let resp = send_json(&body);
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                } else if first.starts_with("POST /switch ") {
                    let v: Value = serde_json::from_slice(&req_body).unwrap_or_default();
                    let on = v["on"].as_bool().unwrap_or(false);
                    switch_srv.store(on, Ordering::SeqCst);
                    let body = json!({ "on": on }).to_string();
                    let resp = send_json(&body);
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                } else if first.starts_with("GET /events ") {
                    authed_srv.fetch_add(1, Ordering::SeqCst);
                    // HTTP/1.1 chunked Server-Sent Events stream
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\n\r\n";
                    if reader.get_mut().write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = reader.get_mut().flush().await;
                    let Some(mut rx) = ev_rx.lock().await.take() else {
                        return;
                    };
                    while let Some(data) = rx.recv().await {
                        let event_bytes = format!("data: {data}\n\n");
                        let chunk = format!("{:x}\r\n{event_bytes}\r\n", event_bytes.len());
                        if reader.get_mut().write_all(chunk.as_bytes()).await.is_err() {
                            break;
                        }
                        if reader.get_mut().flush().await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });

    let manifest_toml = format!(
        r#"
id = "panel-sse"
name = "Panel SSE"
category = "sensors"
summary = "Local SSE push panel"

[http]
port = {port}
cleartext = true
headers = {{ "X-Api-Key" = "secret://api_key" }}
stream = {{ kind = "sse", path = "/events" }}

[discovery]
probe = "/info"
targets = "panels"

[profiles]
sensor = ["switch", "motion", "button"]

[[fields]]
key = "api_key"
label = "API key"
kind = "secret"
required = true
"#
    );
    let derived = PluginManifest::parse(&manifest_toml)
        .unwrap()
        .derive_with_lan_ranges(&["127.0.0.0/8"])
        .unwrap();
    let codec = Arc::new(PsychoScriptCodec::compile(SSE_CODEC_JS, &derived).unwrap());
    let transport = http_transport(&derived, vault_broker("panel-sse", "api_key", PUSH_SECRET));
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        codec,
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Hall Panel", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();

    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    // Tick 1 discovers the panel and starts its host-owned SSE push stream automatically.
    ticks.tick().await;
    let name = harness
        .next_fact_matching("/panel-sse/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.path.as_str(), "/panel-sse/hall-panel");

    // Push instant motion + TWO IDENTICAL button presses (no manual ticks needed!).
    ev_tx.send(r#"{"motion":true}"#.to_string()).await.unwrap();
    ev_tx
        .send(r#"{"press":"single"}"#.to_string())
        .await
        .unwrap();
    ev_tx
        .send(r#"{"press":"single"}"#.to_string())
        .await
        .unwrap();

    let motion = harness
        .next_fact_matching("/panel-sse/hall-panel", hub::schema("motion@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(motion.payload, json!({ "detected": true }));

    let press1 = harness
        .next_fact_matching("/panel-sse/hall-panel", hub::schema("button@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(press1.payload, json!({ "press": "single" }));

    let press2 = harness
        .next_fact_matching("/panel-sse/hall-panel", hub::schema("button@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(press2.payload, json!({ "press": "single" }));
    assert_ne!(
        press1.id, press2.id,
        "each identical button press emits its own Fact"
    );

    assert!(
        sse_authed.load(Ordering::SeqCst) >= 1,
        "SSE stream carried Vault secret header"
    );

    // Urgent command jumps ahead cleanly while SSE stream remains open!
    let switched = harness
        .request(
            "/panel-sse/hall-panel",
            hub::schema("switch@1"),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(switched.payload, json!({ "on": true }));
    assert!(switch_on.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_push_stream_delivers_events_with_vault_secret() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ws_authed = Arc::new(AtomicUsize::new(0));
    let ws_authed_srv = Arc::clone(&ws_authed);

    // Minimal loopback HTTP + RFC 6455 WebSocket server
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ws_authed = Arc::clone(&ws_authed_srv);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut first = String::new();
                if reader.read_line(&mut first).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut headers = Vec::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                    }
                }
                let ok_secret = headers
                    .iter()
                    .any(|(k, v)| k == "x-api-key" && v == PUSH_SECRET);
                if !ok_secret {
                    let _ = reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                if first.starts_with("GET /info ") {
                    let body = r#"{"id":"ws-btn","name":"WS Button"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                    return;
                }
                if first.starts_with("GET /ws ") {
                    ws_authed.fetch_add(1, Ordering::SeqCst);
                    let key = headers
                        .iter()
                        .find(|(k, _)| k == "sec-websocket-key")
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("");
                    let accept = ws_accept_key(key);
                    let upgrade = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    let _ = reader.get_mut().write_all(upgrade.as_bytes()).await;
                    // Send two identical button press text frames (unmasked server frames)
                    let payload = br#"{"press":"double"}"#;
                    let mut frame = vec![0x81, payload.len() as u8];
                    frame.extend_from_slice(payload);
                    let _ = reader.get_mut().write_all(&frame).await;
                    let _ = reader.get_mut().write_all(&frame).await;
                    let _ = reader.get_mut().flush().await;
                    // Keep socket open briefly until client closes
                    let mut sink = [0u8; 64];
                    let _ = tokio::time::timeout(WAIT, reader.read(&mut sink)).await;
                }
            });
        }
    });

    let manifest_toml = format!(
        r#"
id = "panel-ws"
name = "Panel WS"
category = "sensors"
summary = "Local WebSocket push panel"

[http]
port = {port}
cleartext = true
headers = {{ "X-Api-Key" = "secret://api_key" }}
stream = {{ kind = "ws", path = "/ws" }}

[discovery]
probe = "/info"
targets = "panels"

[profiles]
sensor = ["button"]

[[fields]]
key = "api_key"
label = "API key"
kind = "secret"
required = true
"#
    );
    let derived = PluginManifest::parse(&manifest_toml)
        .unwrap()
        .derive_with_lan_ranges(&["127.0.0.0/8"])
        .unwrap();
    let ws_codec_js = r#"
function identify(reply) {
  const info = reply.json();
  return [{ id: info.id, profile: "sensor", name: info.name }];
}
function decodeEvent(dev, frame) {
  const ev = frame.json();
  return ev.press ? { button: { press: String(ev.press) } } : {};
}
"#;
    let codec = Arc::new(PsychoScriptCodec::compile(ws_codec_js, &derived).unwrap());
    let transport = http_transport(&derived, vault_broker("panel-ws", "api_key", PUSH_SECRET));
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        codec,
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("WS Button", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();

    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await;
    let p1 = harness
        .next_fact_matching("/panel-ws/ws-btn", hub::schema("button@1"), WAIT)
        .await
        .unwrap();
    let p2 = harness
        .next_fact_matching("/panel-ws/ws-btn", hub::schema("button@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(p1.payload, json!({ "press": "double" }));
    assert_eq!(p2.payload, json!({ "press": "double" }));
    assert_ne!(p1.id, p2.id);
    assert!(ws_authed.load(Ordering::SeqCst) >= 1);
}

// -----------------------------------------------------------------------------
// 3. mDNS endpoint injection E2E (local IP accepted & identified; 8.8.8.8 rejected)
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mdns_endpoint_injection_accepts_local_and_rejects_public_ips() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let router = Router::new().route(
        "/json/info",
        get(move || {
            let hits = Arc::clone(&hits_srv);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(json!({ "mac": "wled01", "name": "Studio Strip" }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let manifest_toml = format!(
        r#"
id = "wled-mdns"
name = "WLED"
category = "lights"
summary = "mDNS-discovered local light"

[http]
port = {port}

[discovery]
probe = "/json/info"
mdns = "_wled._tcp"

[profiles]
strip = ["switch"]
"#
    );
    let wled_codec_js = r#"
function identify(reply) {
  const info = reply.json();
  return [{ id: info.mac, profile: "strip", name: info.name }];
}
function poll(dev) {
  return "/json/info";
}
function decodeState(dev, reply) {
  return { switch: { on: true } };
}
function encodeCommand(dev, cmd) {
  return null;
}
"#;
    let derived = PluginManifest::parse(&manifest_toml)
        .unwrap()
        .derive_with_lan_ranges(&["127.0.0.0/8"])
        .unwrap();
    let codec = Arc::new(PsychoScriptCodec::compile(wled_codec_js, &derived).unwrap());
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let transport = http_transport(&derived, broker);
    let (adapter, _ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        codec,
        transport,
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let (adapter, discovery) = adapter.with_discovery_handle();

    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    // Public IP 8.8.8.8 MUST be rejected with zero probes sent
    let public_err = discovery
        .on_discovered_endpoint(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), port)
        .await
        .expect_err("public IP 8.8.8.8 must be rejected");
    assert!(
        public_err.to_string().contains("outside the local ranges"),
        "{public_err}"
    );

    // Link-local cloud metadata IP MUST be rejected
    let meta_err = discovery
        .on_discovered_endpoint(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), port)
        .await
        .expect_err("metadata IP must be rejected");
    assert!(
        meta_err.to_string().contains("outside the local ranges"),
        "{meta_err}"
    );

    // Wrong port MUST be rejected
    let port_err = discovery
        .on_discovered_endpoint(IpAddr::V4(Ipv4Addr::LOCALHOST), port.saturating_add(1))
        .await
        .expect_err("undeclared port must be rejected");
    assert!(port_err.to_string().contains("declared port"), "{port_err}");

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no rejected endpoint was probed"
    );

    // Local IP on declared port MUST be accepted, probed, identified and mounted!
    discovery
        .on_discovered_endpoint(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        .await
        .expect("local mDNS endpoint accepted");

    let name = harness
        .next_fact_matching("/wled-mdns/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.path.as_str(), "/wled-mdns/wled01");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_push_stream_reconnects_after_drop_and_decode_event_falls_back_to_decode_state() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sse_connections = Arc::new(AtomicUsize::new(0));
    let sse_conn_srv = Arc::clone(&sse_connections);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let sse_conn_srv = Arc::clone(&sse_conn_srv);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut first = String::new();
                if reader.read_line(&mut first).await.unwrap_or(0) == 0 {
                    return;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if line.trim().is_empty() {
                        break;
                    }
                }
                if first.starts_with("GET /info ") {
                    let body = r#"{"id":"reconn-1","name":"Door Sensor"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                    return;
                }
                if first.starts_with("GET /events ") {
                    let n = sse_conn_srv.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        // Drop the first connection immediately to force host reconnect backoff.
                        return;
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {\"motion\":true}\n\n";
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                    let mut sink = [0u8; 16];
                    let _ = tokio::time::timeout(WAIT, reader.read(&mut sink)).await;
                }
            });
        }
    });

    let manifest_toml = format!(
        r#"
id = "reconn-sse"
name = "Reconn SSE"
category = "sensors"
summary = "Reconnect + decodeState fallback"

[http]
port = {port}
stream = {{ kind = "sse", path = "/events" }}

[discovery]
probe = "/info"
targets = "sensors"

[profiles]
sensor = ["motion"]
"#
    );
    // Notice: NO decodeEvent() function -- verifies automatic fallback to decodeState()!
    let fallback_codec_js = r#"
function identify(reply) {
  const info = reply.json();
  return [{ id: info.id, profile: "sensor", name: info.name }];
}
function decodeState(dev, reply) {
  const d = reply.json();
  return d.motion !== undefined ? { motion: { detected: !!d.motion } } : {};
}
"#;
    let derived = PluginManifest::parse(&manifest_toml)
        .unwrap()
        .derive_with_lan_ranges(&["127.0.0.0/8"])
        .unwrap();
    let codec = Arc::new(PsychoScriptCodec::compile(fallback_codec_js, &derived).unwrap());
    assert!(!codec.exports().decode_event);
    assert!(codec.exports().decode_state);

    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let transport = http_transport(&derived, broker);
    let (adapter, ticks) = PluginAdapter::new(
        derived,
        "0.1.0",
        codec,
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Door Sensor", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();

    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await;
    let motion = harness
        .next_fact_matching("/reconn-sse/reconn-1", hub::schema("motion@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(motion.payload, json!({ "detected": true }));
    assert!(
        sse_connections.load(Ordering::SeqCst) >= 2,
        "host reconnected after the first SSE drop"
    );
}
