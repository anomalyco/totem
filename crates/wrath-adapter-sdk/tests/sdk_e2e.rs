//! End-to-end integration tests for `wrath-adapter-sdk`.
//!
//! Proves that tiny (<60-line) HTTP/SSE, TCP-JSON, and Serial-Frame Adapters all boot
//! cleanly on a real hardened `wrath-core` EventBus via `TestHarness`, emit Facts,
//! handle correlated Requests while preserving causality/provenance, and strictly
//! enforce Grants, `Ask` approvals, `SafetyClass::Critical`, and egress/SSRF guards.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use wrath_adapter_sdk::http::{
    run_clock_poller, validate_ca_pem_bundle, EgressPolicy, HttpClient, HttpClientConfig, SseConfig,
    SseDecoder,
};
use wrath_adapter_sdk::schemas::{
    self, AdapterErrorPayload, BrightnessState, CoverState, SwitchState,
};
use wrath_adapter_sdk::serial::{
    ByteChannel, FrameCodec, ReplyAction, SerialFrameClient, SerialFrameConfig,
};
use wrath_adapter_sdk::tcp_json::{
    extract_tag, read_capped_line, DuplexConnector, StreamConnector, TcpJsonClient, TcpJsonConfig,
    TlsConnector, TlsConnectorConfig,
};
use wrath_adapter_sdk::{AdapterApp, HandlerResponse, SdkError, SdkResult, TestHarness};
use wrath_core::{
    BusAction, DeliveryClass, EventKind, ManifestError, PrincipalKind, RejectionReason,
    SafetyClass, SchemaPattern, SubscriberClass,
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
    assert!(approved_resp.provenance().llm_derived);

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
            .resolve(&wrath_core::Path::new("/leap/dimmer-1").unwrap())
            .unwrap();
        let req_ev = wrath_core::Event::request(
            tid,
            wrath_core::Path::new("/leap/dimmer-1").unwrap(),
            schemas::brightness(),
            json!({ "level": 0.85 }),
            2_000,
            wrath_core::PrincipalId::root(),
            wrath_core::Origin::Human,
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
            PrincipalKind::Adapter,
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
    let adapter_principal = wrath_core::PrincipalId::new("/adapters/mock-shades").unwrap();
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

    // An assistant with a pinned grant cannot bypass the Critical ceiling.
    let assistant = harness.register_principal("/principals/assistant", PrincipalKind::LlmAgent,
        SubscriberClass::Agent).unwrap();
    harness.pin_path(&assistant, BusAction::Request, "/shades/garage",
        SchemaPattern::Exact(schemas::cover())).unwrap();
    harness.assert_request_denied(&assistant, "/shades/garage", schemas::cover(),
        json!({"position": 1.0})).await;
    assert_eq!(harness.bus().pending_ask_count(), 0);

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

// ============================================================================
// 5. Async `on_init` startup/discovery hooks and readiness reporting
// ============================================================================

#[tokio::test]
async fn on_init_runs_before_ready_in_order_and_discovery_is_visible() {
    let harness = TestHarness::new();
    let order = Arc::new(parking_lot::Mutex::new(Vec::<&'static str>::new()));
    let init_done = Arc::new(AtomicBool::new(false));

    let first_order = Arc::clone(&order);
    let second_order = Arc::clone(&order);
    let second_done = Arc::clone(&init_done);

    let app = Arc::new(
        AdapterApp::builder("init-probe", "/init-probe")
            .unwrap()
            .mount_thing(
                "/init-probe/lamp-1",
                vec![schemas::switch()],
                vec![schemas::switch()],
            )
            .unwrap()
            .on_init(move |rt| {
                let order = Arc::clone(&first_order);
                async move {
                    assert!(
                        rt.thing("/init-probe/lamp-1").is_some(),
                        "declarative Things must be mounted before on_init runs"
                    );
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    order.lock().push("first");
                    Ok(())
                }
            })
            .on_init(move |rt| {
                let order = Arc::clone(&second_order);
                let done = Arc::clone(&second_done);
                async move {
                    rt.mount_thing(
                        "/init-probe/discovered-1",
                        vec![schemas::switch()],
                        vec![schemas::switch()],
                    )?;
                    order.lock().push("second");
                    done.store(true, Ordering::SeqCst);
                    Ok(())
                }
            })
            .on_request_typed::<SwitchState, _, _>("/init-probe/**", |_req, desired| async move {
                HandlerResponse::typed(&desired)
            })
            .unwrap()
            .build()
            .unwrap(),
    );

    // `mount_app` awaits `wait_ready()`, so returning proves readiness never precedes on_init.
    harness.mount_app(app).await.unwrap();
    assert!(
        init_done.load(Ordering::SeqCst),
        "wait_ready() resolved before every on_init hook completed"
    );
    assert_eq!(*order.lock(), vec!["first", "second"]);

    // Discovery performed inside on_init is mounted and routable once ready.
    let discovered = wrath_core::Path::new("/init-probe/discovered-1").unwrap();
    assert!(harness.bus().paths().resolve(&discovered).is_some());

    let resp = harness
        .request(
            "/init-probe/discovered-1",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.payload, json!({ "on": true }));

    harness.shutdown();
}

#[tokio::test]
async fn on_init_failure_makes_wait_ready_fail_instead_of_hanging() {
    let harness = TestHarness::new();

    let app = Arc::new(
        AdapterApp::builder("init-failing", "/init-failing")
            .unwrap()
            .on_init(|_rt| async move {
                Err(SdkError::handler(
                    "discovery_failed",
                    "local bridge refused the discovery handshake",
                ))
            })
            .build()
            .unwrap(),
    );

    let err = harness
        .mount_app(app)
        .await
        .expect_err("on_init failure must surface through wait_ready()");
    assert!(matches!(err, SdkError::Protocol(_)), "got {err:?}");
}

/// Readiness must cover what every `on_run` runner sets up before its first await.
///
/// A runner usually subscribes first and then waits for events, so if readiness were published
/// before a runner had been polled, an event emitted right after `mount_app` returned would reach
/// no subscriber and be lost for good.
///
/// The interleaving is forced rather than hoped for. The runtime has one worker, and a task parked
/// on `wait_ready` before the adapter starts is woken when the adapter publishes `Pending`, so it
/// is queued on that worker before any runner is spawned. Tokio runs the most recently scheduled
/// task first (its "LIFO slot") only for one task at a time, so a second, idle runner is
/// registered after the subscribing one: whichever slot each task lands in, the parked task runs
/// before the subscribing runner's first poll, and from readiness on it holds the worker until the
/// test has looked. If readiness preceded that first poll, the subscription cannot exist yet when
/// `mount_app` returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn ready_waits_for_every_runner_to_reach_its_first_await() {
    let harness = TestHarness::new();
    let subscribed = Arc::new(AtomicBool::new(false));
    let runner_subscribed = Arc::clone(&subscribed);

    let app = Arc::new(
        AdapterApp::builder("runner-probe", "/runner-probe")
            .unwrap()
            .on_run(move |rt| {
                let subscribed = Arc::clone(&runner_subscribed);
                async move {
                    let subscription = rt.subscribe_observer(
                        "/runner-probe/**",
                        SchemaPattern::Any,
                        DeliveryClass::Latest { capacity: 8 },
                    )?;
                    subscribed.store(true, Ordering::SeqCst);
                    let mut shutdown = rt.shutdown();
                    while !*shutdown.borrow() {
                        tokio::select! {
                            changed = shutdown.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                            }
                            delivery = subscription.recv() => {
                                if delivery.is_none() {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(())
                }
            })
            .on_run(|rt| async move {
                let mut shutdown = rt.shutdown();
                while !*shutdown.borrow() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
                Ok(())
            })
            .build()
            .unwrap(),
    );

    // From readiness on, the parked task blocks the only worker until the test has checked the
    // runner and sends (or drops) `release`.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (parked_tx, parked_rx) = tokio::sync::oneshot::channel();
    let parked_app = Arc::clone(&app);
    let parked = tokio::spawn(async move {
        let _ = parked_tx.send(());
        // Polled right after the send, before the adapter task can reach the worker, so it is
        // parked on the readiness channel when readiness is published.
        let _ = parked_app.wait_ready().await;
        let _ = released.recv();
    });
    parked_rx.await.unwrap();

    harness.mount_app(Arc::clone(&app)).await.unwrap();
    let subscribed_at_ready = subscribed.load(Ordering::SeqCst);
    drop(release);
    parked.await.unwrap();

    assert!(
        subscribed_at_ready,
        "mount_app returned before the on_run runner had subscribed, so an event emitted now \
         would be lost"
    );
    harness.shutdown();
}

// ============================================================================
// 6. Typed shared state via `with_state(S)`
// ============================================================================

#[derive(Clone)]
struct ProbeState {
    prefix: String,
    init_runs: Arc<AtomicUsize>,
    request_runs: Arc<AtomicUsize>,
    run_started: Arc<AtomicBool>,
}

#[tokio::test]
async fn with_state_is_shared_across_init_run_and_request_handlers() {
    let harness = TestHarness::new();
    let state = ProbeState {
        prefix: "/stateful".to_string(),
        init_runs: Arc::new(AtomicUsize::new(0)),
        request_runs: Arc::new(AtomicUsize::new(0)),
        run_started: Arc::new(AtomicBool::new(false)),
    };
    let shared = state.clone();

    let app = Arc::new(
        AdapterApp::builder("stateful-probe", "/stateful")
            .unwrap()
            .mount_thing(
                "/stateful/lamp-1",
                vec![schemas::switch()],
                vec![schemas::switch()],
            )
            .unwrap()
            .mount_thing(
                "/stateful/legacy",
                vec![schemas::switch()],
                vec![schemas::switch()],
            )
            .unwrap()
            // Registered before `with_state`: still functional through the stateless view.
            .on_request_typed::<SwitchState, _, _>("/stateful/legacy", |_req, desired| async move {
                HandlerResponse::typed(&desired)
            })
            .unwrap()
            .with_state(state.clone())
            .on_init(move |rt| {
                let st = rt.state_arc();
                async move {
                    assert_eq!(st.prefix, "/stateful");
                    st.init_runs.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            })
            .on_run(move |rt| {
                let st = rt.state_arc();
                async move {
                    st.run_started.store(true, Ordering::SeqCst);
                    let mut shutdown = rt.shutdown();
                    loop {
                        if *shutdown.borrow() {
                            break;
                        }
                        if shutdown.changed().await.is_err() {
                            break;
                        }
                    }
                    Ok(())
                }
            })
            .on_request_typed::<SwitchState, _, _>("/stateful/lamp-1", move |req, desired| {
                let st = req.state_arc();
                async move {
                    assert_eq!(st.prefix, "/stateful");
                    st.request_runs.fetch_add(1, Ordering::SeqCst);
                    HandlerResponse::typed(&desired)
                }
            })
            .unwrap()
            .build()
            .unwrap(),
    );

    harness.mount_app(app).await.unwrap();

    // 1. on_init observed the typed state before readiness was published.
    assert_eq!(shared.init_runs.load(Ordering::SeqCst), 1);

    // 2. on_run sees the very same state instance.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !shared.run_started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("on_run never observed the shared state");

    // 3. Request handlers read state through RequestContext.
    let resp = harness
        .request("/stateful/lamp-1", schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.payload, json!({ "on": true }));
    assert_eq!(shared.request_runs.load(Ordering::SeqCst), 1);

    // 4. The handler registered before `with_state` still answers requests.
    let legacy = harness
        .request("/stateful/legacy", schemas::switch(), json!({ "on": false }))
        .await
        .unwrap();
    assert!(matches!(legacy.kind, EventKind::Response { .. }));
    assert_eq!(legacy.payload, json!({ "on": false }));
    assert_eq!(
        shared.request_runs.load(Ordering::SeqCst),
        1,
        "the stateless handler must not touch state"
    );

    harness.shutdown();
}

// ============================================================================
// 7. TcpJsonClient connect generations + `on_connect` hooks
// ============================================================================

async fn answer_tcp_json_request<R, W>(reader: &mut R, writer: &mut W) -> Value
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    let request: Value = serde_json::from_str(line.trim()).unwrap();
    let tag = extract_tag(&request, "tag").expect("request carries an injected tag");
    let reply = json!({ "tag": tag, "gen": request["gen"] });
    writer
        .write_all(format!("{reply}\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();
    request
}

#[tokio::test]
async fn tcp_json_on_connect_fires_per_generation_and_can_issue_requests() {
    let (connector, mut server_rx) = DuplexConnector::new(4096);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let generations = Arc::new(parking_lot::Mutex::new(Vec::<u64>::new()));
    let hook_generations = Arc::clone(&generations);

    let config = TcpJsonConfig::default()
        .with_request_timeout(Duration::from_secs(2))
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100))
        .on_connect(move |client, generation| {
            let generations = Arc::clone(&hook_generations);
            async move {
                // Requests issued from on_connect must not deadlock the connection loop.
                let reply = client
                    .request(json!({ "op": "handshake", "gen": generation }))
                    .await?;
                assert_eq!(reply["gen"], json!(generation));
                generations.lock().push(generation);
                Ok(())
            }
        });

    let (client, _notifications) = TcpJsonClient::spawn(connector, config, shutdown_rx);
    assert_eq!(
        client.connect_generation(),
        0,
        "no connection has been established yet"
    );
    let mut gen_rx = client.subscribe_connect_generation();

    // Generation 1.
    let server1 = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let (r1, mut w1) = tokio::io::split(server1);
    let mut reader1 = BufReader::new(r1);
    let request1 = answer_tcp_json_request(&mut reader1, &mut w1).await;
    assert_eq!(request1["gen"], json!(1));

    tokio::time::timeout(Duration::from_secs(2), gen_rx.changed())
        .await
        .expect("connect generation never advanced to 1")
        .unwrap();
    assert_eq!(*gen_rx.borrow_and_update(), 1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while generations.lock().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("on_connect hook never completed for generation 1");
    assert_eq!(*generations.lock(), vec![1]);

    // Drop the stream: the client reconnects and runs the hook again as generation 2.
    drop(reader1);
    drop(w1);

    let server2 = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let (r2, mut w2) = tokio::io::split(server2);
    let mut reader2 = BufReader::new(r2);
    let request2 = answer_tcp_json_request(&mut reader2, &mut w2).await;
    assert_eq!(request2["gen"], json!(2));

    tokio::time::timeout(Duration::from_secs(2), async {
        while client.connect_generation() < 2 || generations.lock().len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("reconnect never produced generation 2");
    assert_eq!(*generations.lock(), vec![1, 2]);
    assert!(client.is_connected());

    drop(shutdown_tx);
}

// ============================================================================
// 8. SerialFrameClient::exchange_with reply classification and resync
// ============================================================================

fn serial_nak_aware(frame: &PlmFrame) -> ReplyAction {
    match frame.cmd {
        0x06 => ReplyAction::Accept,
        0x15 => ReplyAction::Retry,
        _ => ReplyAction::Ignore,
    }
}

#[tokio::test]
async fn serial_exchange_with_nak_retry_exhaustion_and_non_destructive_resync() {
    // 1. NAK then ACK: the command is retried immediately and the NAK never leaks inbound.
    let (adapter_side, peer) = ByteChannel::pair(1024);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = SerialFrameConfig::default().with_timeout_and_retries(
        Duration::from_millis(300),
        2,
        Duration::ZERO,
    );
    let (client, mut inbound) =
        SerialFrameClient::spawn(adapter_side, PlmCodec, config, shutdown_rx);

    let peer_task = tokio::spawn(async move {
        let first = peer.read_chunk(16).await.unwrap();
        assert_eq!(first, vec![0x02, 0x62, 0x00, 0x62]);
        // Negative acknowledgement: valid PLM frame with command byte 0x15.
        peer.write_bytes(&[0x02, 0x15, 0x00, 0x15]).await.unwrap();
        let retry = peer.read_chunk(16).await.unwrap();
        assert_eq!(retry, vec![0x02, 0x62, 0x00, 0x62]);
        peer.write_bytes(&[0x02, 0x06, 0x00, 0x06]).await.unwrap();
        peer
    });

    let reply = client
        .exchange_with(PlmFrame { cmd: 0x62, arg: 0x00 }, serial_nak_aware)
        .await
        .expect("NAK retry should be acknowledged on the second attempt");
    assert_eq!(reply, PlmFrame { cmd: 0x06, arg: 0x00 });
    peer_task.await.unwrap();
    assert!(
        inbound.try_recv().is_err(),
        "the NAK frame leaked into the unsolicited inbound stream"
    );

    // 2. Retry exhaustion surfaces a protocol error instead of timing out silently.
    let (adapter_side, peer) = ByteChannel::pair(1024);
    let (_shutdown_tx2, shutdown_rx2) = watch::channel(false);
    let config = SerialFrameConfig::default().with_timeout_and_retries(
        Duration::from_millis(300),
        1,
        Duration::ZERO,
    );
    let (client, mut inbound) =
        SerialFrameClient::spawn(adapter_side, PlmCodec, config, shutdown_rx2);

    let peer_task = tokio::spawn(async move {
        let _first = peer.read_chunk(16).await.unwrap();
        peer.write_bytes(&[0x02, 0x15, 0x00, 0x15]).await.unwrap();
        let _retry = peer.read_chunk(16).await.unwrap();
        peer.write_bytes(&[0x02, 0x15, 0x00, 0x15]).await.unwrap();
    });

    let err = client
        .exchange_with(PlmFrame { cmd: 0x62, arg: 0x00 }, serial_nak_aware)
        .await
        .expect_err("repeated NAKs must exhaust the retry budget");
    assert!(matches!(err, SdkError::Protocol(_)), "got {err:?}");
    assert!(err.to_string().contains("NAK"), "got {err}");
    peer_task.await.unwrap();
    assert!(inbound.try_recv().is_err());

    // 3. A corrupt leading frame no longer wipes the buffer: the valid frame behind it survives.
    let (adapter_side, peer) = ByteChannel::pair(1024);
    let (_shutdown_tx3, shutdown_rx3) = watch::channel(false);
    let (_client, mut inbound) = SerialFrameClient::spawn(
        adapter_side,
        PlmCodec,
        SerialFrameConfig::default(),
        shutdown_rx3,
    );

    peer.write_bytes(&[0x02, 0x62, 0x00, 0xFF, 0x02, 0x50, 0x01, 0x51])
        .await
        .unwrap();

    let frame = tokio::time::timeout(Duration::from_secs(2), inbound.recv())
        .await
        .expect("valid frame behind corrupt bytes was discarded by resync")
        .unwrap();
    assert_eq!(frame, PlmFrame { cmd: 0x50, arg: 0x01 });
    assert!(
        inbound.try_recv().is_err(),
        "corrupt bytes were forwarded as a frame"
    );

    drop(shutdown_tx);
}

// ============================================================================
// 9. Strict local CA pinning
// ============================================================================

fn generate_test_ca_pem() -> String {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
        .expect("empty SAN list is valid for a CA certificate");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let key_pair = rcgen::KeyPair::generate().expect("test CA key generation");
    params
        .self_signed(&key_pair)
        .expect("self-signed test CA")
        .pem()
}

#[tokio::test]
async fn strict_pin_local_ca_pem_rejects_garbage_and_accepts_a_real_certificate() {
    let base = || HttpClientConfig::new(EgressPolicy::deny_all());

    let empty = base().pin_local_ca_pem(Vec::new()).unwrap_err();
    assert!(matches!(empty, SdkError::Tls(_)), "got {empty:?}");

    let non_utf8 = base()
        .pin_local_ca_pem(vec![0xffu8, 0xfe, 0x00, 0x01])
        .unwrap_err();
    assert!(matches!(non_utf8, SdkError::Tls(_)), "got {non_utf8:?}");

    let not_pem = base()
        .pin_local_ca_pem(b"completely unrelated bytes".to_vec())
        .unwrap_err();
    assert!(matches!(not_pem, SdkError::Tls(_)), "got {not_pem:?}");

    let bad_base64 = base()
        .pin_local_ca_pem(
            b"-----BEGIN CERTIFICATE-----\nnot-base64-@@@\n-----END CERTIFICATE-----\n".to_vec(),
        )
        .unwrap_err();
    assert!(matches!(bad_base64, SdkError::Tls(_)), "got {bad_base64:?}");

    // Valid PEM armour and base64, but the DER payload is not an X.509 certificate.
    let not_a_cert = base()
        .pin_local_ca_pem(
            b"-----BEGIN CERTIFICATE-----\nMDEyMzQ1Njc4OWFiY2RlZg==\n-----END CERTIFICATE-----\n".to_vec(),
        )
        .unwrap_err();
    assert!(matches!(not_a_cert, SdkError::Tls(_)), "got {not_a_cert:?}");

    let pem = generate_test_ca_pem();
    assert!(validate_ca_pem_bundle(pem.as_bytes()).is_ok());
    let pinned = base()
        .pin_local_ca_pem(pem.as_bytes().to_vec())
        .expect("a real CA certificate must be accepted");
    assert!(pinned.pin_only_custom_roots);
    HttpClient::new(pinned).expect("pinning a validated CA builds a hardened client");

    let mut pin_only_empty = base();
    pin_only_empty.pin_only_custom_roots = true;
    let err = HttpClient::new(pin_only_empty)
        .err()
        .expect("pin_only_custom_roots without any certificate must be rejected");
    assert!(matches!(err, SdkError::Tls(_)), "got {err:?}");

    let unvalidated = base().add_root_cert_pem(b"still not a certificate".to_vec());
    let err = HttpClient::new(unvalidated)
        .err()
        .expect("unvalidated custom roots must be rejected at build time");
    assert!(matches!(err, SdkError::Tls(_)), "got {err:?}");
}

// ============================================================================
// 10. Critical-Thing TestHarness ergonomics on cover@1
// ============================================================================

#[tokio::test]
async fn critical_thing_helpers_pin_root_and_adapter_grants_without_blocking_asks() {
    let harness = TestHarness::new();

    // Glob allow created BEFORE the Thing mounts, so Critical protection downgrades it to Ask.
    let agent = harness
        .register_principal(
            "/principals/cover-agent",
            PrincipalKind::Adapter,
            SubscriberClass::Agent,
        )
        .unwrap();
    harness
        .allow(
            &agent,
            BusAction::Request,
            "/critical/**",
            SchemaPattern::Exact(schemas::cover()),
        )
        .unwrap();

    let thing_id = harness
        .mount_critical_thing(
            "/critical/garage",
            vec![schemas::cover()],
            vec![schemas::cover()],
        )
        .unwrap();
    assert_eq!(
        harness
            .bus()
            .paths()
            .resolve(&wrath_core::Path::new("/critical/garage").unwrap()),
        Some(thing_id)
    );

    // Root observer interest can be pinned directly on the mounted Thing.
    harness
        .pin_observer("/critical/garage", SchemaPattern::Exact(schemas::cover()))
        .unwrap();

    // Root Emit is Thing-pinned, so a Critical Fact is accepted AND observed immediately.
    harness
        .emit(
            "/critical/garage",
            schemas::cover(),
            json!({ "position": 0.25, "action": "open" }),
        )
        .unwrap();
    let observed = harness
        .next_fact_matching(
            "/critical/garage",
            schemas::cover(),
            Duration::from_secs(1),
        )
        .await
        .expect("root observer must see a Thing-pinned Critical Fact without timeouts");
    assert_eq!(observed.payload["position"], 0.25);

    // One helper call pins the adapter's Emit/Receive plus the root observer's Receive.
    let adapter = harness
        .register_principal(
            "/adapters/critical-shades",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .unwrap();
    let pinned_id = harness
        .pin_adapter_critical_thing(&adapter, "/critical/garage", schemas::cover())
        .unwrap();
    assert_eq!(pinned_id, thing_id);

    harness
        .emit_as(
            &adapter,
            "/critical/garage",
            schemas::cover(),
            json!({ "position": 0.75, "action": "open" }),
        )
        .unwrap();
    let observed = harness
        .next_fact_matching(
            "/critical/garage",
            schemas::cover(),
            Duration::from_secs(1),
        )
        .await
        .expect("adapter-pinned Critical Fact must reach the root observer");
    assert_eq!(observed.payload["position"], 0.75);

    // Non-root principals stay unpinned: a Critical Request still suspends for approval.
    let pending = harness
        .assert_ask_required(
            &agent,
            "/critical/garage",
            schemas::cover(),
            json!({ "position": 1.0, "action": "open" }),
        )
        .await;
    assert_eq!(pending.ask().schema, schemas::cover());
    drop(pending);

    // Unknown paths are reported instead of silently pinning nothing.
    let missing = harness
        .pin_observer("/critical/absent", SchemaPattern::Exact(schemas::cover()))
        .unwrap_err();
    assert!(matches!(missing, SdkError::Core(_)), "got {missing:?}");

    harness.shutdown();
}

// ============================================================================
// 11. Adversarial regressions: loop leaks, stalled peers, overflow, panics
// ============================================================================

/// C1: dropping every external `TcpJsonClient` handle must stop the connection loop instead of
/// leaking it (the `on_connect` hook client must not keep the loop alive).
#[tokio::test]
async fn tcp_json_connection_loop_exits_when_the_external_handle_is_dropped() {
    let (connector, mut server_rx) = DuplexConnector::new(4096);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = TcpJsonConfig::default()
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100))
        .on_connect(|_client, _generation| async move { Ok(()) });

    let (client, _notifications) = TcpJsonClient::spawn(connector, config, shutdown_rx);
    let mut gen_rx = client.subscribe_connect_generation();

    let server = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .expect("no initial connection")
        .expect("duplex connector closed");
    let (_server_r, _server_w) = tokio::io::split(server);

    tokio::time::timeout(Duration::from_secs(2), gen_rx.changed())
        .await
        .expect("connect generation never advanced")
        .expect("connect generation channel closed too early");
    assert_eq!(*gen_rx.borrow_and_update(), 1);

    // The peer stream stays open on purpose: only the dropped handle may stop the loop.
    drop(client);

    let closed = tokio::time::timeout(Duration::from_secs(2), gen_rx.changed())
        .await
        .expect("connection loop leaked after the last external handle was dropped");
    assert!(
        closed.is_err(),
        "connect generation channel must close once the loop exits"
    );
}

/// C3: an un-drained notification stream must never deadlock the read loop, so request/response
/// correlation keeps working after far more unsolicited frames than the buffer holds.
#[tokio::test]
async fn tcp_json_overflows_notifications_without_deadlocking_request_correlation() {
    let (connector, mut server_rx) = DuplexConnector::new(65536);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = TcpJsonConfig::default()
        .with_request_timeout(Duration::from_secs(2))
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100));
    // `_notifications` is deliberately never drained: the 128-slot channel must overflow.
    let (client, _notifications) = TcpJsonClient::spawn(connector, config, shutdown_rx);

    let server = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .expect("no initial connection")
        .expect("duplex connector closed");
    let (server_r, mut server_w) = tokio::io::split(server);
    let mut server_reader = BufReader::new(server_r);

    let mut flood = String::new();
    for i in 0..200 {
        flood.push_str(&format!("{{\"push\":{i}}}\n"));
    }
    server_w.write_all(flood.as_bytes()).await.unwrap();
    server_w.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let requester = client.clone();
    let request_task =
        tokio::spawn(async move { requester.request(json!({ "op": "ping" })).await });

    let request = answer_tcp_json_request(&mut server_reader, &mut server_w).await;
    assert_eq!(request["op"], "ping");

    let reply = tokio::time::timeout(Duration::from_secs(2), request_task)
        .await
        .expect("request never resolved after a notification overflow")
        .expect("request task panicked")
        .expect("request failed");
    assert_eq!(reply["tag"], request["tag"]);
}

/// H1: a 64 KiB JSON line split across many reads must survive concurrent 5 ms keepalive ticks
/// (`read_capped_line` has to be cancel-safe across `select!` iterations).
#[tokio::test]
async fn tcp_json_reads_a_64kib_line_while_keepalive_pings_fire() {
    let (connector, mut server_rx) = DuplexConnector::new(8192);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = TcpJsonConfig::default()
        .with_keepalive(Duration::from_millis(5), json!({ "ping": true }))
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100));
    let (_client, mut notifications) = TcpJsonClient::spawn(connector, config, shutdown_rx);

    let server = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .expect("no initial connection")
        .expect("duplex connector closed");
    let (server_r, mut server_w) = tokio::io::split(server);

    // Drain outbound keepalive pings so the adapter's writes never block.
    let drainer = tokio::spawn(async move {
        let mut reader = BufReader::new(server_r);
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            line.clear();
        }
    });

    let big = "x".repeat(64 * 1024);
    let frame = json!({ "push": big }).to_string();
    for chunk in frame.as_bytes().chunks(1024) {
        server_w.write_all(chunk).await.unwrap();
        // Yield so keepalive ticks genuinely interleave with a half-read line.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    server_w.write_all(b"\n").await.unwrap();
    server_w.flush().await.unwrap();

    let received = tokio::time::timeout(Duration::from_secs(5), notifications.recv())
        .await
        .expect("the 64 KiB line never arrived intact")
        .expect("notification channel closed");
    assert_eq!(received["push"].as_str().map(str::len), Some(64 * 1024));

    drainer.abort();
}

/// H2a: a stalled peer (nobody reads the socket) must make `request()` time out instead of
/// wedging the caller forever.
#[tokio::test]
async fn tcp_json_request_times_out_when_the_write_stalls() {
    let (connector, mut server_rx) = DuplexConnector::new(256);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = TcpJsonConfig::default()
        .with_request_timeout(Duration::from_millis(150))
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100));
    let (client, _notifications) = TcpJsonClient::spawn(connector, config, shutdown_rx);

    let server = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .expect("no initial connection")
        .expect("duplex connector closed");
    // Keep the stream open but never read from it: the 256-byte buffer fills and writes stall.
    let (_server_r, _server_w) = tokio::io::split(server);

    let err = tokio::time::timeout(
        Duration::from_secs(3),
        client.request(json!({ "blob": "a".repeat(200_000) })),
    )
    .await
    .expect("request() hung on a stalled write")
    .unwrap_err();
    assert!(matches!(err, SdkError::Timeout(_)), "got {err:?}");
}

/// H2b: frames still queued when a connection dies are failed (never replayed onto the next
/// connection), and the fresh request after reconnect is the first thing the peer sees.
#[tokio::test]
async fn tcp_json_fails_queued_frames_on_disconnect_and_never_replays_them() {
    let (connector, mut server_rx) = DuplexConnector::new(256);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = TcpJsonConfig::default()
        .with_request_timeout(Duration::from_secs(2))
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100));
    let (client, _notifications) = TcpJsonClient::spawn(connector, config, shutdown_rx);

    let server1 = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .expect("no initial connection")
        .expect("duplex connector closed");
    let (server1_r, server1_w) = tokio::io::split(server1);

    // Block the loop inside a write to the peer that never reads.
    let big_blob = "a".repeat(100_000);
    let blocked = {
        let client = client.clone();
        tokio::spawn(async move { client.send(json!({ "big": big_blob })).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    // This frame stays queued behind the stalled write until the connection dies.
    let queued = {
        let client = client.clone();
        tokio::spawn(async move { client.send(json!({ "stale": true })).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!queued.is_finished(), "the second frame should still be queued");

    drop(server1_r);
    drop(server1_w);

    let _ = tokio::time::timeout(Duration::from_secs(2), blocked)
        .await
        .expect("blocked send never resolved");
    let queued_err = tokio::time::timeout(Duration::from_secs(2), queued)
        .await
        .expect("queued send never resolved")
        .expect("queued send task panicked")
        .unwrap_err();
    assert!(
        matches!(queued_err, SdkError::Disconnected(_)),
        "queued frame should be failed, got {queued_err:?}"
    );

    // Reconnect: the first frame the new peer sees must be the fresh request, not the stale one.
    let server2 = tokio::time::timeout(Duration::from_secs(2), server_rx.recv())
        .await
        .expect("client never reconnected")
        .expect("duplex connector closed");
    let (server2_r, mut server2_w) = tokio::io::split(server2);
    let mut server2_reader = BufReader::new(server2_r);

    let requester = client.clone();
    let request_task =
        tokio::spawn(async move { requester.request(json!({ "op": "fresh" })).await });
    let first_frame = answer_tcp_json_request(&mut server2_reader, &mut server2_w).await;
    assert_eq!(first_frame["op"], "fresh");
    assert!(
        first_frame.get("stale").is_none(),
        "a stale frame from the previous connection was replayed"
    );
    tokio::time::timeout(Duration::from_secs(2), request_task)
        .await
        .expect("fresh request never resolved")
        .expect("request task panicked")
        .expect("fresh request failed");
}

/// C2 + H10: an un-drained inbound stream must not deadlock exchanges, and NAKs arriving during
/// the retry backoff must not consume retry budget (they are treated as unsolicited traffic).
#[tokio::test]
async fn serial_survives_inbound_overflow_and_ignores_naks_during_retry_backoff() {
    let (adapter_side, peer) = ByteChannel::pair(65536);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    // One retry only: a second NAK during backoff would exhaust the budget under the old bug.
    let config = SerialFrameConfig::default().with_timeout_and_retries(
        Duration::from_millis(400),
        1,
        Duration::from_millis(60),
    );
    // `_inbound` is deliberately never drained: the 128-slot channel must overflow.
    let (client, _inbound) = SerialFrameClient::spawn(adapter_side, PlmCodec, config, shutdown_rx);

    let mut flood = Vec::new();
    for i in 0..200u8 {
        flood.extend_from_slice(&[0x02, 0x50, i, 0x50 ^ i]);
    }
    peer.write_bytes(&flood).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let peer_task = tokio::spawn(async move {
        let first = peer.read_chunk(16).await.unwrap();
        assert_eq!(first, vec![0x02, 0x62, 0x00, 0x62]);

        // First NAK: arms the retry delay and consumes the single retry.
        peer.write_bytes(&[0x02, 0x15, 0x00, 0x15]).await.unwrap();
        // Second NAK during the backoff window: must be ignored, never consume retry budget.
        peer.write_bytes(&[0x02, 0x15, 0x00, 0x15]).await.unwrap();

        // The retransmission must still happen, and the ACK must resolve the exchange.
        let retry = peer.read_chunk(16).await.unwrap();
        assert_eq!(retry, vec![0x02, 0x62, 0x00, 0x62]);
        peer.write_bytes(&[0x02, 0x06, 0x00, 0x06]).await.unwrap();
        peer
    });

    let reply = tokio::time::timeout(
        Duration::from_secs(3),
        client.exchange_with(PlmFrame { cmd: 0x62, arg: 0x00 }, serial_nak_aware),
    )
    .await
    .expect("exchange deadlocked behind a full inbound buffer")
    .expect("NAK during retry backoff consumed the retry budget");
    assert_eq!(reply, PlmFrame { cmd: 0x06, arg: 0x00 });

    let _peer = peer_task.await.unwrap();
}

/// Models an `on_init` hook that blows up mid-discovery (returns `SdkResult<()>` by diverging).
fn panicking_init_hook() -> SdkResult<()> {
    panic!("discovery hook exploded");
}

/// H4: a panicking `on_init` must publish a failure instead of hanging `wait_ready()`, and a
/// stopped adapter must report `Disconnected`.
#[tokio::test]
async fn panicking_on_init_fails_wait_ready_and_stopped_app_reports_disconnected() {
    let harness = TestHarness::new();

    let panicking = Arc::new(
        AdapterApp::builder("init-panics", "/init-panics")
            .unwrap()
            .on_init(|_rt| async move { panicking_init_hook() })
            .build()
            .unwrap(),
    );
    let err = harness
        .mount_app(panicking)
        .await
        .expect_err("a panicking on_init must surface as a readiness failure, not a hang");
    assert!(matches!(err, SdkError::Protocol(_)), "got {err:?}");

    // A cleanly stopped adapter reports Disconnected instead of a stale Ready.
    let stopped = Arc::new(
        AdapterApp::builder("stopper", "/stopper")
            .unwrap()
            .build()
            .unwrap(),
    );
    harness.mount_app(Arc::clone(&stopped)).await.unwrap();
    harness.shutdown();

    let stop_err = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match stopped.wait_ready().await {
                Err(err) => break err,
                Ok(()) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .expect("stopped adapter never published a terminal state");
    assert!(matches!(stop_err, SdkError::Disconnected(_)), "got {stop_err:?}");
}

/// H5 + H7 + M11: secrets never reach `Debug`, CA bundles reject private keys, and connector
/// egress policies block cloud metadata before any TLS handshake.
#[tokio::test]
async fn tls_and_http_configs_redact_secrets_and_connector_egress_blocks_metadata() {
    let ca_pem = generate_test_ca_pem();
    let key_pem = rcgen::KeyPair::generate()
        .expect("test key generation")
        .serialize_pem();
    let key_body = key_pem
        .lines()
        .nth(1)
        .expect("PEM key has a body line")
        .to_string();

    // H7: `TlsConnectorConfig::Debug` must redact the client private key.
    let tls_config = TlsConnectorConfig::new("127.0.0.1:8081", "bridge.local")
        .with_client_auth_pem(ca_pem.clone().into_bytes(), key_pem.clone().into_bytes());
    let rendered = format!("{tls_config:?}");
    assert!(rendered.contains("[REDACTED]"), "got {rendered}");
    assert!(!rendered.contains("PRIVATE KEY"), "got {rendered}");
    assert!(!rendered.contains(&key_body), "private key body leaked: {rendered}");

    // H7: header values (bridge keys, bearer tokens) must never be printed.
    let http_config = HttpClientConfig::new(EgressPolicy::deny_all())
        .default_header("X-Bridge-Key", "super-secret-bridge-key")
        .expect("valid header");
    assert!(!format!("{http_config:?}").contains("super-secret-bridge-key"));
    assert!(http_config
        .default_headers
        .get("x-bridge-key")
        .expect("header present")
        .is_sensitive());

    let sse_config = SseConfig::default()
        .header("Authorization", "Bearer s3cr3t-token")
        .expect("valid header");
    assert!(!format!("{sse_config:?}").contains("s3cr3t-token"));
    assert!(sse_config
        .headers
        .get("authorization")
        .expect("header present")
        .is_sensitive());

    // M11: a PEM bundle mixing a certificate with a private key is rejected outright.
    let mixed = format!("{ca_pem}{key_pem}");
    let err = match validate_ca_pem_bundle(mixed.as_bytes()) {
        Ok(_) => panic!("a CA bundle containing a private key must be rejected"),
        Err(err) => err,
    };
    assert!(matches!(err, SdkError::Tls(_)), "got {err:?}");
    assert!(
        err.to_string().contains("private key"),
        "unexpected rejection reason: {err}"
    );

    // H5/H6: the TLS connector's egress policy blocks the cloud metadata endpoint pre-handshake.
    let connector = TlsConnector::new(
        TlsConnectorConfig::new("169.254.169.254:8081", "metadata.google.internal")
            .with_egress_policy(EgressPolicy::local_only(["169.254.0.0/16"])),
    )
    .expect("TLS connector builds");
    let err = match connector.connect().await {
        Ok(_) => panic!("cloud metadata must be blocked by the connector egress policy"),
        Err(err) => err,
    };
    assert!(matches!(err, SdkError::EgressDenied(_)), "got {err:?}");
}

/// Runs an adapter and hands back how its run ended.
struct RunOutcome {
    inner: Arc<dyn wrath_core::Adapter>,
    ended: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<Result<(), wrath_core::CoreError>>>>,
}

#[async_trait::async_trait]
impl wrath_core::Adapter for RunOutcome {
    fn manifest(&self) -> &wrath_core::AdapterManifest {
        self.inner.manifest()
    }

    async fn run(
        &self,
        ctx: wrath_core::AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), wrath_core::CoreError> {
        let result = self.inner.run(ctx, shutdown).await;
        if let Some(ended) = self.ended.lock().take() {
            let _ = ended.send(result.clone());
        }
        result
    }
}

/// A background runner is the adapter's connection: when it ends with an error the adapter
/// stops with that error, so whoever supervises it sees it is not working.
#[tokio::test]
async fn a_runner_that_fails_stops_the_adapter_with_its_error() {
    let harness = TestHarness::new();
    let app = AdapterApp::builder("gives-up", "/gives-up")
        .expect("builder")
        .on_run(|_rt| async { Err(SdkError::Timeout("the bridge did not answer".to_string())) })
        .build()
        .expect("app");
    let (ended_tx, ended_rx) = tokio::sync::oneshot::channel();
    let probe = Arc::new(RunOutcome {
        inner: Arc::new(app),
        ended: parking_lot::Mutex::new(Some(ended_tx)),
    });
    harness.mount_adapter(probe).await.expect("started");
    let ended = tokio::time::timeout(Duration::from_secs(5), ended_rx)
        .await
        .expect("the run ends")
        .expect("reported");
    let message = ended.expect_err("a failed runner fails the adapter").to_string();
    assert!(message.contains("the bridge did not answer"), "{message}");
}

/// A device whose certificate authority the hub has no copy of: the hub learns the
/// certificate it presents once, then every later connection must present exactly that one.
#[tokio::test]
async fn a_presented_certificate_is_learned_once_and_then_pinned() {
    use tokio::io::AsyncWriteExt as _;
    use wrath_adapter_sdk::tcp_json::capture_presented_certificate;

    let key_pair = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["bridge.local".to_string()])
        .expect("params")
        .self_signed(&key_pair)
        .expect("self-signed");
    let der = cert.der().to_vec();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).expect("key der");
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(vec![rustls::pki_types::CertificateDer::from(der.clone())], key)
    .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.write_all(b"{\"ok\":true}\n").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let config = || {
        let mut config = TlsConnectorConfig::new(addr.to_string(), "bridge.local");
        config.egress = Some(EgressPolicy::local_only(["127.0.0.0/8"]));
        config
    };
    let pem = capture_presented_certificate(&config()).await.expect("learned");
    let parsed: Vec<_> = rustls_pemfile::certs(&mut std::io::Cursor::new(pem.clone()))
        .collect::<Result<_, _>>()
        .expect("PEM");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].as_ref(), der.as_slice());

    let pinned = TlsConnector::new(config().pin_only_custom_ca(pem)).expect("pinned connector");
    pinned.connect().await.expect("the same device is accepted");

    let other = generate_test_ca_pem();
    let wrong = TlsConnector::new(config().pin_only_custom_ca(other.into_bytes())).expect("connector");
    assert!(wrong.connect().await.is_err(), "another certificate is refused");

    let mut outside = config();
    outside.egress = Some(EgressPolicy::local_only(["10.0.0.0/8"]));
    assert!(capture_presented_certificate(&outside).await.is_err(), "never outside its policy");
}

/// A certificate saved on first use as a fingerprint: the same device is accepted, any other
/// certificate is refused with a plain reason, and the verifier says it saw a different one.
#[tokio::test]
async fn a_saved_fingerprint_accepts_only_that_certificate() {
    use tokio::io::AsyncWriteExt as _;
    use wrath_adapter_sdk::tls_pin::{certificate_fingerprint, FingerprintPinVerifier, CERTIFICATE_CHANGED};

    let key_pair = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["printer.local".to_string()])
        .expect("params")
        .self_signed(&key_pair)
        .expect("self-signed");
    let der = cert.der().to_vec();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).expect("key der");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![rustls::pki_types::CertificateDer::from(der.clone())], key)
        .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.write_all(b"ok\n").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let connect = |pin: String| {
        let provider = Arc::clone(&provider);
        async move {
            let verifier = FingerprintPinVerifier::new(&pin, Arc::clone(&provider)).expect("pin");
            let changed = verifier.mismatch_seen();
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            let tcp = tokio::net::TcpStream::connect(addr).await.expect("tcp");
            let name = rustls::pki_types::ServerName::try_from("printer.local").expect("name");
            let outcome = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, tcp)
                .await
                .map(|_| ())
                .map_err(|err| err.to_string());
            (outcome, changed.load(std::sync::atomic::Ordering::SeqCst))
        }
    };

    let (same, changed) = connect(certificate_fingerprint(&der)).await;
    assert!(same.is_ok(), "{same:?}");
    assert!(!changed);

    let (other, changed) = connect(certificate_fingerprint(b"another printer")).await;
    let refused = other.expect_err("another certificate is refused");
    assert!(refused.contains(CERTIFICATE_CHANGED), "{refused}");
    assert!(changed);
}
