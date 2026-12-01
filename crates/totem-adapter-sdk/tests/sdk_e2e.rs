//! End-to-end integration tests for `totem-adapter-sdk`.
//!
//! Proves that tiny (<60-line) HTTP/SSE, TCP-JSON, and Serial-Frame Adapters all boot
//! cleanly on a real hardened `totem-core` EventBus via `TestHarness`, emit Facts,
//! handle correlated Requests while preserving causality/provenance, and strictly
//! enforce Grants, `Ask` approvals, `SafetyClass::Critical`, and egress/SSRF guards.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event as AxumSseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, put};
use axum::{Json, Router};
use bytes::{Buf, BufMut, BytesMut};
use futures_util::stream;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use totem_adapter_sdk::http::{
    run_clock_poller, EgressPolicy, HttpClient, HttpClientConfig, SseConfig, SseDecoder,
};
use totem_adapter_sdk::schemas::{
    self, AdapterErrorPayload, BrightnessState, CoverState, SwitchState,
};
use totem_adapter_sdk::serial::{
    ByteChannel, FrameCodec, SerialFrameClient, SerialFrameConfig,
};
use totem_adapter_sdk::tcp_json::{
    extract_tag, read_capped_line, DuplexConnector, TcpJsonClient, TcpJsonConfig,
};
use totem_adapter_sdk::{AdapterApp, HandlerResponse, SdkError, SdkResult, TestHarness};
use totem_core::{
    BusAction, EventKind, ManifestError, PrincipalKind, RejectionReason, SafetyClass,
    SchemaPattern, SubscriberClass,
};

// ============================================================================
// 1. Tiny (<60-line) Mock HTTP / SSE Adapter + Clock Polling Equivalence
// ============================================================================

/// Builds a complete bidirectional HTTP REST + SSE Adapter in ~40 lines.
fn build_mock_http_sse_adapter(base_url: String) -> SdkResult<Arc<AdapterApp>> {
    let client = HttpClient::new(HttpClientConfig::new(EgressPolicy::local_only([
        "127.0.0.0/8",
    ])))?;
    let sse_client = client.clone();
    let sse_url = format!("{base_url}/events");
    let put_url = format!("{base_url}/lamp");

    let app = AdapterApp::builder("mock-http-bridge", "/http-bridge")?
        .egress_local_only(["127.0.0.0/8"])
        .mount_thing("/http-bridge/lamp-1", vec![schemas::switch()], vec![schemas::switch()])?
        .on_request_typed::<SwitchState, _, _>("/http-bridge/lamp-1", move |req, desired| {
            let http = client.clone();
            let url = put_url.clone();
            async move {
                let updated: SwitchState = http.put_json(&url, &desired).await?;
                let _ = req.emit_typed_fact_caused_by(&updated);
                HandlerResponse::typed(&updated)
            }
        })?
        .on_run(move |rt| {
            let http = sse_client.clone();
            let url = sse_url.clone();
            async move {
                let lamp = rt.thing("/http-bridge/lamp-1").expect("mounted at boot");
                let cfg = SseConfig::default()
                    .with_backoff(Duration::from_millis(25), Duration::from_millis(200));
                http.stream_sse(&url, cfg, rt.shutdown(), move |ev| {
                    let lamp = lamp.clone();
                    async move {
                        if let Ok(state) = ev.json::<SwitchState>() {
                            let _ = lamp.emit_typed(&state);
                        }
                        Ok(())
                    }
                })
                .await
            }
        })
        .build()?;
    Ok(Arc::new(app))
}

#[derive(Clone, Default)]
struct MockHttpBridgeState {
    sse_connects: Arc<AtomicUsize>,
    lamp_on: Arc<parking_lot::Mutex<bool>>,
}

async fn start_mock_http_bridge() -> (String, MockHttpBridgeState) {
    let state = MockHttpBridgeState::default();
    let router = Router::new()
        .route(
            "/events",
            get(|State(st): State<MockHttpBridgeState>| async move {
                let attempt = st.sse_connects.fetch_add(1, Ordering::SeqCst);
                let payload = if attempt == 0 {
                    json!({ "on": true }).to_string()
                } else {
                    json!({ "on": false }).to_string()
                };
                // First connection closes after 1 event to verify automatic SSE reconnect!
                let items = vec![Ok::<_, std::convert::Infallible>(
                    AxumSseEvent::default()
                        .id(format!("ev-{attempt}"))
                        .event("update")
                        .data(payload),
                )];
                Sse::new(stream::iter(items)).keep_alive(KeepAlive::default())
            }),
        )
        .route(
            "/state",
            get(|State(st): State<MockHttpBridgeState>| async move {
                let on = *st.lamp_on.lock();
                Json(SwitchState { on })
            }),
        )
        .route(
            "/lamp",
            put(
                |State(st): State<MockHttpBridgeState>, Json(body): Json<SwitchState>| async move {
                    *st.lamp_on.lock() = body.on;
                    Json(body)
                },
            ),
        )
        .route("/redirect", get(|| async { Redirect::temporary("/state") }))
        .route(
            "/huge",
            get(|| async { (StatusCode::OK, "x".repeat(4096)).into_response() }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn mock_http_sse_adapter_e2e_facts_requests_reconnect_and_grants() {
    let (base_url, bridge_state) = start_mock_http_bridge().await;
    let harness = TestHarness::new();

    let adapter = build_mock_http_sse_adapter(base_url).unwrap();
    harness.mount_app(adapter).await.unwrap();

    // 1. SSE push delivers initial switch@1 Fact.
    let ev1 = harness
        .next_event_matching("/http-bridge/lamp-1", schemas::switch(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev1.kind, EventKind::Fact);
    assert_eq!(ev1.payload, json!({ "on": true }));

    // 2. After first SSE stream closes, exponential backoff reconnects and emits second Fact.
    let ev2 = harness
        .next_event_matching("/http-bridge/lamp-1", schemas::switch(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev2.payload, json!({ "on": false }));
    assert!(bridge_state.sse_connects.load(Ordering::SeqCst) >= 2);

    // 3. Correlated switch@1 Request updates the mock HTTP bridge and returns correlated Response.
    let resp = harness
        .request("/http-bridge/lamp-1", schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.schema, schemas::switch());
    assert_eq!(resp.payload, json!({ "on": true }));
    assert!(resp.causality.caused_by.is_some());
    assert!(*bridge_state.lamp_on.lock());

    // 4. Malformed payload returns correlated adapter.error@1 Response cleanly.
    let bad_resp = harness
        .request(
            "/http-bridge/lamp-1",
            schemas::switch(),
            json!({ "wrong_field": 123 }),
        )
        .await
        .unwrap();
    assert!(matches!(bad_resp.kind, EventKind::Response { .. }));
    assert_eq!(bad_resp.schema, schemas::adapter_error());
    let err_payload: AdapterErrorPayload = serde_json::from_value(bad_resp.payload).unwrap();
    assert!(!err_payload.ok);
    assert_eq!(err_payload.code, "invalid_payload");

    // 5. Core Grants enforced: unauthorized principal is Denied; Ask principal suspends & approves.
    let stranger = harness
        .register_principal(
            "/principals/stranger",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .assert_request_denied(
            &stranger,
            "/http-bridge/lamp-1",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await;

    let agent = harness
        .register_principal(
            "/principals/agent",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .unwrap();
    harness
        .ask(
            &agent,
            BusAction::Request,
            "/http-bridge/**",
            SchemaPattern::Exact(schemas::switch()),
        )
        .unwrap();
    harness
        .allow(
            &agent,
            BusAction::Receive,
            "/http-bridge/**",
            SchemaPattern::Exact(schemas::switch()),
        )
        .unwrap();

    let pending = harness
        .assert_ask_required(
            &agent,
            "/http-bridge/lamp-1",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await;
    let approved_resp = pending.approve().await.unwrap();
    assert!(matches!(approved_resp.kind, EventKind::Response { .. }));
    assert_eq!(approved_resp.payload, json!({ "on": false }));
    assert!(approved_resp.provenance.llm_derived);

    harness.shutdown();
}

#[tokio::test]
async fn clock_poller_produces_identical_events_to_sse_push() {
    let (base_url, bridge_state) = start_mock_http_bridge().await;
    *bridge_state.lamp_on.lock() = true;

    let harness = TestHarness::new();
    let client = HttpClient::new(HttpClientConfig::new(EgressPolicy::local_only([
        "127.0.0.0/8",
    ])))
    .unwrap();
    let poll_url = format!("{base_url}/state");

    let poller_app = Arc::new(
        AdapterApp::builder("mock-http-poller", "/polled")
            .unwrap()
            .egress_local_only(["127.0.0.0/8"])
            .allow_clock_ticks()
            .mount_thing("/polled/lamp-1", vec![schemas::switch()], vec![])
            .unwrap()
            .on_run(move |rt| {
                let http = client.clone();
                let url = poll_url.clone();
                async move {
                    let lamp = rt.thing("/polled/lamp-1").unwrap();
                    run_clock_poller(&rt, "/clock/**", move |_tick, tick_event| {
                        let http = http.clone();
                        let url = url.clone();
                        let lamp = lamp.clone();
                        async move {
                            let state: SwitchState = http.get_json(&url).await?;
                            lamp.emit_typed_caused_by(&tick_event, &state)?;
                            Ok(())
                        }
                    })
                    .await
                }
            })
            .build()
            .unwrap(),
    );

    harness.mount_app(poller_app).await.unwrap();
    // Give the background poller task a tick to attach its observer subscription.
    tokio::time::sleep(Duration::from_millis(25)).await;

    let tick_id = harness
        .emit_clock_tick("/clock/every-5s", "every-5s", 1)
        .unwrap();

    let polled_ev = harness
        .next_event_matching("/polled/lamp-1", schemas::switch(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(polled_ev.kind, EventKind::Fact);
    assert_eq!(polled_ev.payload, json!({ "on": true }));
    assert_eq!(polled_ev.causality.caused_by, Some(tick_id));

    harness.shutdown();
}

#[tokio::test]
async fn http_client_hardening_ssrf_redirects_size_cap_utf8_sse_and_url_redaction() {
    let (base_url, _) = start_mock_http_bridge().await;

    // 1. Cloud metadata 169.254.169.254 is blocked EVEN when 169.254.0.0/16 is in LocalOnly!
    let local_client = HttpClient::new(HttpClientConfig::new(EgressPolicy::local_only([
        "127.0.0.0/8",
        "169.254.0.0/16",
    ])))
    .unwrap();
    let err = local_client
        .get_json::<Value>("http://169.254.169.254/latest/meta-data/")
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::EgressDenied(_)), "got {err:?}");

    // 2. HostPattern blocks loopback / private IPs (SSRF prevention).
    let public_client =
        HttpClient::new(HttpClientConfig::new(EgressPolicy::hosts(["127.0.0.1"]))).unwrap();
    let ssrf_err = public_client
        .get_json::<Value>(&format!("{base_url}/state"))
        .await
        .unwrap_err();
    assert!(
        matches!(ssrf_err, SdkError::EgressDenied(_)),
        "got {ssrf_err:?}"
    );

    // 3. Redirects are NEVER followed (redirect::Policy::none()).
    let redir_err = local_client
        .get_json::<Value>(&format!("{base_url}/redirect"))
        .await
        .unwrap_err();
    assert!(
        matches!(redir_err, SdkError::HttpStatus { status: 307 | 302, .. }),
        "expected non-followed redirect status, got {redir_err:?}"
    );

    // 4. Response body size cap rejects oversized responses.
    let capped_client = HttpClient::new(
        HttpClientConfig::new(EgressPolicy::local_only(["127.0.0.0/8"])).max_response_bytes(512),
    )
    .unwrap();
    let cap_err = capped_client
        .get_json::<Value>(&format!("{base_url}/huge"))
        .await
        .unwrap_err();
    assert!(
        matches!(cap_err, SdkError::PayloadTooLarge { limit: 512, .. }),
        "got {cap_err:?}"
    );

    // 5. Transport errors never leak URL query secrets (err.without_url()).
    let secret_token = "super_secret_query_token_999";
    let closed_port_err = local_client
        .get_json::<Value>(&format!("http://127.0.0.1:1/api?api_key={secret_token}"))
        .await
        .unwrap_err();
    let rendered = closed_port_err.to_string();
    assert!(
        !rendered.contains(secret_token),
        "URL secret leaked in error message: {rendered}"
    );

    // 6. Incremental SSE decoder handles multi-byte UTF-8 split mid-codepoint across chunks.
    let mut decoder = SseDecoder::default();
    let raw = "event: note\nid: 7\ndata: {\"label\":\"caf\u{00e9} \u{1f4a1}\"}\n\n".as_bytes();
    let mut events = Vec::new();
    for chunk in raw.chunks(2) {
        events.extend(decoder.push_bytes(chunk));
    }
    assert_eq!(events.len(), 1);
    let ev = events.remove(0).unwrap();
    assert_eq!(ev.event.as_deref(), Some("note"));
    assert_eq!(ev.id.as_deref(), Some("7"));
    let parsed: Value = ev.json().unwrap();
    assert_eq!(parsed["label"], "caf\u{00e9} \u{1f4a1}");
}

// ============================================================================
// 2. Tiny (<60-line) Mock TCP / TLS Line-Delimited JSON Adapter
// ============================================================================

/// Builds a complete bidirectional TCP-JSON Adapter (nested LEAP-style tags + keepalive + reconnect) in ~45 lines.
fn build_mock_tcp_json_adapter(
    connector: DuplexConnector,
    client_slot: Arc<parking_lot::Mutex<Option<TcpJsonClient>>>,
) -> SdkResult<Arc<AdapterApp>> {
    let slot_req = Arc::clone(&client_slot);
    let app = AdapterApp::builder("mock-leap", "/leap")?
        .egress_local_only(["127.0.0.0/8"])
        .mount_thing("/leap/dimmer-1", vec![schemas::brightness()], vec![schemas::brightness()])?
        .on_request_typed::<BrightnessState, _, _>("/leap/dimmer-1", move |req, desired| {
            let slot = Arc::clone(&slot_req);
            async move {
                let tcp = slot
                    .lock()
                    .clone()
                    .ok_or_else(|| SdkError::Disconnected("tcp-json not started".to_string()))?;
                let reply = tcp
                    .request(json!({
                        "CommuniqueType": "CreateRequest",
                        "Body": { "Zone": 1, "Level": desired.level }
                    }))
                    .await?;
                let confirmed = BrightnessState {
                    level: reply["Body"]["Level"].as_f64().unwrap_or(desired.level),
                };
                let _ = req.emit_typed_fact_caused_by(&confirmed);
                HandlerResponse::typed(&confirmed)
            }
        })?
        .on_run(move |rt| {
            let conn = connector.clone();
            let slot = Arc::clone(&client_slot);
            async move {
                let cfg = TcpJsonConfig::default()
                    .with_tag_field("Header.ClientTag")
                    .with_keepalive(Duration::from_millis(60), json!({ "CommuniqueType": "Ping" }))
                    .with_backoff(Duration::from_millis(20), Duration::from_millis(100));
                let (client, mut notifs) = TcpJsonClient::spawn(conn, cfg, rt.shutdown());
                *slot.lock() = Some(client);
                let dimmer = rt.thing("/leap/dimmer-1").expect("mounted at boot");
                while let Some(msg) = notifs.recv().await {
                    if let Some(level) = msg["Body"]["Level"].as_f64() {
                        let _ = dimmer.emit_typed(&BrightnessState { level });
                    }
                }
                Ok(())
            }
        })
        .build()?;
    Ok(Arc::new(app))
}

#[tokio::test]
async fn mock_tcp_json_adapter_e2e_push_request_keepalive_and_reconnect() {
    let harness = TestHarness::new();
    let (connector, mut server_rx) = DuplexConnector::new(4096);
    let client_slot = Arc::new(parking_lot::Mutex::new(None));

    let adapter = build_mock_tcp_json_adapter(connector, Arc::clone(&client_slot)).unwrap();
    harness.mount_app(adapter).await.unwrap();

    // 1. Accept first in-memory duplex connection and push an unsolicited dimmer notification.
    let server1 = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let (r1, mut w1) = tokio::io::split(server1);
    let mut reader1 = BufReader::new(r1);
    w1.write_all(b"{\"CommuniqueType\":\"ReadResponse\",\"Body\":{\"Level\":0.42}}\n")
        .await
        .unwrap();
    w1.flush().await.unwrap();

    let push_ev = harness
        .next_event_matching("/leap/dimmer-1", schemas::brightness(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(push_ev.kind, EventKind::Fact);
    assert_eq!(push_ev.payload, json!({ "level": 0.42 }));

    // 2. Verify keepalive ping arrives on the wire.
    let mut ping_line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader1.read_line(&mut ping_line))
        .await
        .unwrap()
        .unwrap();
    let ping_json: Value = serde_json::from_str(ping_line.trim()).unwrap();
    assert_eq!(ping_json["CommuniqueType"], "Ping");

    // 3. Submit a correlated brightness@1 Request; server echoes back with matching Header.ClientTag.
    let req_task = {
        let bus = Arc::clone(harness.bus());
        let tid = bus
            .paths()
            .resolve(&totem_core::Path::new("/leap/dimmer-1").unwrap())
            .unwrap();
        let req_ev = totem_core::Event::request(
            tid,
            totem_core::Path::new("/leap/dimmer-1").unwrap(),
            schemas::brightness(),
            json!({ "level": 0.85 }),
            2_000,
            totem_core::PrincipalId::root(),
            totem_core::Origin::Human,
        );
        tokio::spawn(async move { bus.request(req_ev).await })
    };

    let req_json = loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader1.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        let val: Value = serde_json::from_str(line.trim()).unwrap();
        if val["CommuniqueType"] == "CreateRequest" {
            break val;
        }
    };
    let tag = extract_tag(&req_json, "Header.ClientTag").expect("request carries ClientTag");
    let reply = json!({
        "CommuniqueType": "CreateResponse",
        "Header": { "ClientTag": tag },
        "Body": { "Level": 0.85 }
    });
    w1.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
    w1.flush().await.unwrap();

    let resp = req_task.await.unwrap().unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.payload, json!({ "level": 0.85 }));

    // Confirm the Request handler emitted the causally linked 0.85 Fact.
    let updated_fact = harness
        .next_fact_matching("/leap/dimmer-1", schemas::brightness(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(updated_fact.payload, json!({ "level": 0.85 }));
    assert!(updated_fact.causality.caused_by.is_some());

    // 4. Drop first connection -> client auto-reconnects cleanly and receives second server push.
    harness.drain_events();
    drop(reader1);
    drop(w1);

    let mut server2 = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    server2
        .write_all(b"{\"CommuniqueType\":\"ReadResponse\",\"Body\":{\"Level\":0.99}}\n")
        .await
        .unwrap();
    server2.flush().await.unwrap();

    let reconnect_ev = harness
        .next_fact_matching("/leap/dimmer-1", schemas::brightness(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(reconnect_ev.payload, json!({ "level": 0.99 }));

    // 5. Verify line size cap helper rejects oversized lines without unbounded buffering.
    let (mut client_w, server_r) = tokio::io::duplex(256);
    client_w.write_all(&[b'a'; 128]).await.unwrap();
    client_w.write_all(b"\n").await.unwrap();
    let mut capped_reader = BufReader::new(server_r);
    let mut buf = Vec::new();
    let cap_err = read_capped_line(&mut capped_reader, &mut buf, 64)
        .await
        .unwrap_err();
    assert!(matches!(cap_err, SdkError::PayloadTooLarge { limit: 64, .. }));

    harness.shutdown();
}

// ============================================================================
// 3. Tiny (<60-line) Mock Serial / Binary Frame Adapter (PLM-Style Codec)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlmFrame {
    cmd: u8,
    arg: u8,
}

struct PlmCodec;

impl FrameCodec for PlmCodec {
    type Frame = PlmFrame;

    fn decode(&mut self, src: &mut BytesMut) -> SdkResult<Option<Self::Frame>> {
        // Skip leading noise bytes until sync byte 0x02.
        while !src.is_empty() && src[0] != 0x02 {
            src.advance(1);
        }
        if src.len() < 4 {
            return Ok(None);
        }
        let cmd = src[1];
        let arg = src[2];
        let chk = src[3];
        src.advance(4);
        if (cmd ^ arg) != chk {
            return Err(SdkError::Protocol("PLM checksum mismatch".to_string()));
        }
        Ok(Some(PlmFrame { cmd, arg }))
    }

    fn encode(&mut self, frame: &Self::Frame, dst: &mut BytesMut) -> SdkResult<()> {
        dst.put_u8(0x02);
        dst.put_u8(frame.cmd);
        dst.put_u8(frame.arg);
        dst.put_u8(frame.cmd ^ frame.arg);
        Ok(())
    }
}

/// Builds a complete bidirectional Serial-Frame Adapter in ~45 lines.
fn build_mock_serial_adapter(
    channel: ByteChannel,
    serial_slot: Arc<parking_lot::Mutex<Option<SerialFrameClient<PlmFrame>>>>,
) -> SdkResult<Arc<AdapterApp>> {
    let slot_req = Arc::clone(&serial_slot);
    let app = AdapterApp::builder("mock-plm", "/plm")?
        .hardware("serial:mock-plm-0")
        .mount_thing("/plm/relay-1", vec![schemas::switch()], vec![schemas::switch()])?
        .on_request_typed::<SwitchState, _, _>("/plm/relay-1", move |req, desired| {
            let slot = Arc::clone(&slot_req);
            async move {
                let serial = slot
                    .lock()
                    .clone()
                    .ok_or_else(|| SdkError::Disconnected("serial loop not ready".to_string()))?;
                let frame = PlmFrame {
                    cmd: 0x62,
                    arg: u8::from(desired.on),
                };
                let ack = serial
                    .exchange(frame, |reply| reply.cmd == 0x06)
                    .await?;
                let confirmed = SwitchState { on: ack.arg != 0 };
                let _ = req.emit_typed_fact_caused_by(&confirmed);
                HandlerResponse::typed(&confirmed)
            }
        })?
        .on_run(move |rt| {
            let transport = channel.clone();
            let slot = Arc::clone(&serial_slot);
            async move {
                let cfg = SerialFrameConfig::default().with_timeout_and_retries(
                    Duration::from_millis(80),
                    2,
                    Duration::from_millis(20),
                );
                let (client, mut inbound) =
                    SerialFrameClient::spawn(transport, PlmCodec, cfg, rt.shutdown());
                *slot.lock() = Some(client);
                let relay = rt.thing("/plm/relay-1").expect("mounted at boot");
                while let Some(frame) = inbound.recv().await {
                    if frame.cmd == 0x50 {
                        let _ = relay.emit_typed(&SwitchState { on: frame.arg != 0 });
                    }
                }
                Ok(())
            }
        })
        .build()?;
    Ok(Arc::new(app))
}

#[tokio::test]
async fn mock_serial_frame_adapter_e2e_unsolicited_frames_and_retry_exchange() {
    let harness = TestHarness::new();
    let (adapter_chan, peer_chan) = ByteChannel::pair(1024);
    let serial_slot = Arc::new(parking_lot::Mutex::new(None));

    let adapter = build_mock_serial_adapter(adapter_chan, Arc::clone(&serial_slot)).unwrap();
    harness.mount_app(adapter).await.unwrap();

    // Wait briefly for on_run to spawn SerialFrameClient.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1. Send leading garbage bytes + fragmented unsolicited PLM frame [0x02, 0x50, 0x01, 0x51].
    peer_chan.write_bytes(&[0xFF, 0xAA, 0x02, 0x50]).await.unwrap();
    peer_chan.write_bytes(&[0x01, 0x50 ^ 0x01]).await.unwrap();

    let ev = harness
        .next_event_matching("/plm/relay-1", schemas::switch(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev.kind, EventKind::Fact);
    assert_eq!(ev.payload, json!({ "on": true }));

    // 2. Peer simulates dropping the first attempt and ACKing the automatic retry!
    let peer_task = tokio::spawn(async move {
        // Read first attempt (drop without replying to force timeout + retry).
        let first = peer_chan.read_chunk(16).await.unwrap();
        assert_eq!(first, vec![0x02, 0x62, 0x00, 0x62]);
        // Read retry attempt and respond with ACK frame [0x02, 0x06, 0x00, 0x06].
        let retry = peer_chan.read_chunk(16).await.unwrap();
        assert_eq!(retry, vec![0x02, 0x62, 0x00, 0x62]);
        peer_chan.write_bytes(&[0x02, 0x06, 0x00, 0x06]).await.unwrap();
    });

    let resp = harness
        .request("/plm/relay-1", schemas::switch(), json!({ "on": false }))
        .await
        .unwrap();
    peer_task.await.unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.payload, json!({ "on": false }));

    harness.shutdown();
}

// ============================================================================
// 4. Common Schemas, SafetyClass::Critical on cover@1, Exfiltration Triangle
// ============================================================================

#[tokio::test]
async fn common_schemas_cover_critical_ask_and_manifest_security_gates() {
    let harness = TestHarness::new();

    // Verify every required standard schema is pre-registered in TestHarness.
    let expected = [
        schemas::switch(),
        schemas::brightness(),
        schemas::color_temp(),
        schemas::temperature(),
        schemas::humidity(),
        schemas::occupancy(),
        schemas::cover(),
        schemas::thermostat(),
        schemas::sun(),
        schemas::clock_tick(),
    ];
    for name in &expected {
        assert!(
            harness.bus().schemas().get(name).is_some(),
            "missing standard schema {name}"
        );
    }
    assert_eq!(
        harness.bus().schemas().safety_class(&schemas::cover()),
        SafetyClass::Critical
    );

    // Exfiltration Triangle: DirectLocalOnly secret + internet egress MUST be rejected at build time.
    let exfil_err = AdapterApp::builder("bad-exfil", "/bad")
        .unwrap()
        .secret_direct_local("local_pin")
        .egress_hosts(["api.example.com"])
        .build()
        .err()
        .expect("Exfiltration Triangle must fail manifest validation");
    assert!(
        matches!(
            exfil_err,
            SdkError::Manifest(ManifestError::ExfiltrationTriangleViolation { .. })
        ),
        "expected ExfiltrationTriangleViolation, got {exfil_err:?}"
    );

    // Grant an agent PathGlob Allow on /shades/** BEFORE mounting the cover Thing.
    let agent = harness
        .register_principal(
            "/principals/shade-agent",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .unwrap();
    harness
        .allow(
            &agent,
            BusAction::Request,
            "/shades/**",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();
    harness
        .allow(
            &agent,
            BusAction::Receive,
            "/shades/**",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();

    // Mount cover adapter AFTER the agent's glob grant so mounted_at > grant.created_at.
    let cover_app = Arc::new(
        AdapterApp::builder("mock-shades", "/shades")
            .unwrap()
            .mount_thing("/shades/garage", vec![schemas::cover()], vec![schemas::cover()])
            .unwrap()
            .on_request_typed::<CoverState, _, _>("/shades/garage", |_req, desired| async move {
                HandlerResponse::typed(&desired)
            })
            .unwrap()
            .build()
            .unwrap(),
    );
    harness.mount_app(cover_app).await.unwrap();

    // Pin adapter's own Emit/Receive grants AND agent's Receive grant to the newly mounted Critical ThingId.
    // Agent's Request grant remains the pre-mount PathGlob so actuating Critical cover@1 triggers Ask!
    let adapter_principal = totem_core::PrincipalId::new("/adapters/mock-shades").unwrap();
    harness
        .pin_path(
            &adapter_principal,
            BusAction::Emit,
            "/shades/garage",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();
    harness
        .pin_path(
            &adapter_principal,
            BusAction::Receive,
            "/shades/garage",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();
    harness
        .pin_path(
            &agent,
            BusAction::Receive,
            "/shades/garage",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();

    // Because cover@1 is SafetyClass::Critical, agent's pre-existing PathGlob Allow downgrades to Ask!
    let pending_ask = harness
        .assert_ask_required(
            &agent,
            "/shades/garage",
            schemas::cover(),
            json!({ "position": 1.0, "action": "open" }),
        )
        .await;
    assert_eq!(pending_ask.ask().schema, schemas::cover());

    // Human approves -> cover adapter executes and responds!
    let approved = pending_ask.approve().await.unwrap();
    assert!(
        matches!(approved.kind, EventKind::Response { .. }),
        "expected Response, got {:?}",
        approved.kind
    );
    assert_eq!(approved.payload["position"], 1.0);

    // Disabling policy mode causes Critical/Ask requests to fail closed with Denied!
    harness.disable_policy_mode();
    harness
        .assert_request_denied(
            &agent,
            "/shades/garage",
            schemas::cover(),
            json!({ "position": 0.0, "action": "close" }),
        )
        .await;

    // Explicitly pinning the agent to the ThingId allows actuation cleanly.
    harness
        .pin_path(
            &agent,
            BusAction::Request,
            "/shades/garage",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();
    harness
        .pin_path(
            &agent,
            BusAction::Receive,
            "/shades/garage",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();
    let pinned_resp = harness
        .request_as(
            &agent,
            "/shades/garage",
            schemas::cover(),
            json!({ "position": 0.0, "action": "close" }),
            2_000,
        )
        .await
        .unwrap();
    assert!(matches!(pinned_resp.kind, EventKind::Response { .. }));
    assert_eq!(pinned_resp.payload["position"], 0.0);

    // Unhandled schema on the mounted path produces core RejectionReason::NoRoute.
    let no_route = harness
        .request("/shades/garage", schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert!(matches!(
        no_route.kind,
        EventKind::Rejection {
            reason: RejectionReason::NoRoute,
            ..
        }
    ));

    harness.shutdown();
}
