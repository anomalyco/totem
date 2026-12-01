//! End-to-end integration tests for `totem-demo` running on an ephemeral port.

use std::net::SocketAddr;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_core::{EventKind, Path, SafetyClass, SchemaName};
use totem_demo::DemoApp;
use totem_protocol::{
    openapi_spec, ApprovalDecisionRequest, HealthResponse, PathsResponse, RequestResponse,
    SchemasResponse, SubmitRequestBody,
};

struct HttpReply {
    status: u16,
    body: String,
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&Value>,
) -> HttpReply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body_str = json_body.map(|v| v.to_string()).unwrap_or_default();

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if json_body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_str.len()));
    }
    req.push_str("\r\n");
    req.push_str(&body_str);

    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").expect("valid HTTP response");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body = if is_chunked {
        decode_chunked(rest)
    } else {
        rest.to_string()
    };

    HttpReply { status, body }
}

fn decode_chunked(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some((size_line, after_size)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let chunk = &after_size[..size.min(after_size.len())];
        out.push_str(chunk);
        rest = &after_size[(size + 2).min(after_size.len())..];
    }
    out
}

#[tokio::test]
async fn demo_boots_serves_ui_v1_api_and_executes_all_live_scenarios() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app = DemoApp::with_listener(listener).await.unwrap();
    let addr = app.addr();

    // 1. GET / returns 200 HTML with embedded zero-dependency Control Plane
    let index = http_request(addr, "GET", "/", None, None).await;
    assert_eq!(index.status, 200);
    assert!(index.body.contains("<!DOCTYPE html>"));
    assert!(index.body.contains("TOTEM"));
    assert!(index.body.contains("/v1/openapi.json"));

    // 2. GET /v1/health returns ok with all demo adapters running
    let health_resp = http_request(addr, "GET", "/v1/health", None, None).await;
    assert_eq!(health_resp.status, 200);
    let health: HealthResponse = serde_json::from_str(&health_resp.body).unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.bus_id.as_str(), "totem-demo-bus");
    assert!(health.adapters_running >= 10);

    // 3. GET /v1/openapi.json returns canonical OpenAPI 3.1 spec
    let spec_resp = http_request(addr, "GET", "/v1/openapi.json", None, None).await;
    assert_eq!(spec_resp.status, 200);
    let live_spec: Value = serde_json::from_str(&spec_resp.body).unwrap();
    assert_eq!(live_spec, openapi_spec());

    // 4. Fetch session token & verify GET /v1/paths + GET /v1/schemas
    let sess_resp = http_request(addr, "GET", "/demo/session", None, None).await;
    assert_eq!(sess_resp.status, 200);
    let sess: Value = serde_json::from_str(&sess_resp.body).unwrap();
    let token = sess["token"].as_str().unwrap().to_string();

    let paths_resp = http_request(addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(paths_resp.status, 200);
    let paths: PathsResponse = serde_json::from_str(&paths_resp.body).unwrap();
    let mounted: Vec<&str> = paths.paths.iter().map(|r| r.primary_path.as_str()).collect();
    for expected in [
        "/rooms/kitchen/ceiling-light",
        "/rooms/living/lamp",
        "/rooms/entry/front-door-lock",
        "/rooms/hallway/motion",
        "/rooms/living/thermostat",
        "/rooms/entry/keypad",
        "/cars/model-y",
        "/money/checking",
        "/weather/local",
    ] {
        assert!(
            mounted.contains(&expected),
            "expected Thing '{expected}' in /v1/paths, got: {mounted:?}"
        );
    }

    let schemas_resp = http_request(addr, "GET", "/v1/schemas", Some(&token), None).await;
    assert_eq!(schemas_resp.status, 200);
    let schemas: SchemasResponse = serde_json::from_str(&schemas_resp.body).unwrap();
    let lock_schema = schemas
        .schemas
        .iter()
        .find(|s| s.name.as_str() == "lock@1")
        .expect("lock@1 registered");
    assert_eq!(lock_schema.safety, SafetyClass::Critical);
    let pin_schema = schemas
        .schemas
        .iter()
        .find(|s| s.name.as_str() == "pin.entry@1")
        .expect("pin.entry@1 registered");
    assert!(pin_schema.ephemeral);

    // 5. Direct actuation via public POST /v1/requests (thermostat setpoint)
    let therm_req = http_request(
        addr,
        "POST",
        "/v1/requests",
        Some(&token),
        Some(
            &serde_json::to_value(SubmitRequestBody {
                path: Path::new("/rooms/living/thermostat").unwrap(),
                schema: SchemaName::parse("thermostat.request@1").unwrap(),
                payload: json!({ "target_c": 22.5, "mode": "heat" }),
                deadline_ms: 3_000,
                caused_by: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(therm_req.status, 200);
    let rr: RequestResponse = serde_json::from_str(&therm_req.body).unwrap();
    assert!(matches!(rr.outcome.kind, EventKind::Response { .. }));
    assert_eq!(rr.outcome.payload["target_c"], 22.5);

    // 6. Scenario 1: Motion -> Flow -> Kitchen Light
    let sc1 = http_request(addr, "POST", "/demo/scenarios/motion-flow", None, None).await;
    assert_eq!(sc1.status, 200);
    let sc1_json: Value = serde_json::from_str(&sc1.body).unwrap();
    assert_eq!(sc1_json["ok"], true, "motion-flow response: {sc1_json}");
    assert_eq!(sc1_json["details"]["light_on"], true);

    // 7. Scenario 2: Flow Loop Attack -> deterministic LoopDetected at hop_count == 0
    let sc2 = http_request(addr, "POST", "/demo/scenarios/loop-attack", None, None).await;
    assert_eq!(sc2.status, 200);
    let sc2_json: Value = serde_json::from_str(&sc2.body).unwrap();
    assert_eq!(sc2_json["ok"], true, "loop-attack response: {sc2_json}");
    assert_eq!(sc2_json["details"]["hop_count"], 0);
    assert_eq!(sc2_json["details"]["reason"]["code"], "loop_detected");

    // 8. Scenario 3: AI Prompt-Injection Attack -> blocked by monotonic taint tracking
    let sc3 = http_request(addr, "POST", "/demo/scenarios/prompt-injection", None, None).await;
    assert_eq!(sc3.status, 200);
    let sc3_json: Value = serde_json::from_str(&sc3.body).unwrap();
    assert_eq!(sc3_json["ok"], true, "prompt-injection response: {sc3_json}");
    assert_eq!(sc3_json["details"]["door_locked"], true);
    assert_eq!(sc3_json["details"]["provenance"]["tainted_by_external"], true);
    assert_eq!(sc3_json["details"]["provenance"]["llm_derived"], true);
    assert_eq!(sc3_json["details"]["reason"]["code"], "denied");

    // 9. Scenario 4: Human Ask Approval Flow -> SHA-256 bound POST /v1/approvals/{id}
    let sc4 = http_request(addr, "POST", "/demo/scenarios/human-ask", None, None).await;
    assert_eq!(sc4.status, 200);
    let sc4_json: Value = serde_json::from_str(&sc4.body).unwrap();
    assert_eq!(sc4_json["ok"], true, "human-ask response: {sc4_json}");
    let approval_id = sc4_json["details"]["approval_id"].as_str().unwrap();
    let correlation_id = serde_json::from_value(sc4_json["details"]["correlation_id"].clone()).unwrap();
    let payload_hash = sc4_json["details"]["payload_hash"].as_str().unwrap().to_string();
    let expires_at = serde_json::from_value(sc4_json["details"]["expires_at"].clone()).unwrap();
    assert_eq!(payload_hash.len(), 64, "expected SHA-256 hex digest");

    let approve_resp = http_request(
        addr,
        "POST",
        &format!("/v1/approvals/{approval_id}"),
        Some(&token),
        Some(
            &serde_json::to_value(ApprovalDecisionRequest {
                correlation_id,
                payload_hash,
                expires_at,
                approved: true,
                reason: Some("e2e approval".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(approve_resp.status, 200, "approval failed: {}", approve_resp.body);

    // Wait briefly for SmartHomeAdapter to process the released unlock request and update retained state.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let lock_tid = app
        .bus()
        .paths()
        .resolve(&Path::new("/rooms/entry/front-door-lock").unwrap())
        .unwrap();
    let lock_ev = app
        .bus()
        .retained_event(lock_tid, &SchemaName::parse("lock@1").unwrap())
        .expect("retained lock@1 event");
    assert_eq!(lock_ev.payload["locked"], false);

    // 10. Scenario 5: Ephemeral Privacy Test -> hard-excluded from Storage Recorder & Jarvis AI
    let sc5 = http_request(addr, "POST", "/demo/scenarios/ephemeral-pin", None, None).await;
    assert_eq!(sc5.status, 200);
    let sc5_json: Value = serde_json::from_str(&sc5.body).unwrap();
    assert_eq!(sc5_json["ok"], true, "ephemeral-pin response: {sc5_json}");
    assert_eq!(sc5_json["details"]["recorder_ephemeral_received"], 0);
    assert_eq!(sc5_json["details"]["jarvis_ephemeral_received"], 0);
    assert_eq!(
        sc5_json["details"]["recorder_recorded_before"],
        sc5_json["details"]["recorder_recorded_after"],
        "ephemeral PIN must never enter Storage Recorder"
    );

    // 11. Principals & Grants Inspector endpoint
    let principals_resp = http_request(addr, "GET", "/demo/principals", None, None).await;
    assert_eq!(principals_resp.status, 200);
    let principals_json: Value = serde_json::from_str(&principals_resp.body).unwrap();
    assert!(principals_json["principals"].as_array().unwrap().len() >= 8);
    assert_eq!(principals_json["recorder"]["ephemeral_received"], 0);
    assert_eq!(principals_json["jarvis"]["ephemeral_received"], 0);

    app.shutdown();
}

#[tokio::test]
async fn demo_sse_streams_retained_state_and_delivers_ephemeral_pin_only_to_human() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app = DemoApp::with_listener(listener).await.unwrap();
    let addr = app.addr();
    let token = app.root_token().to_string();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /v1/events?path_glob=/**&schema=*&include_retained=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    // Trigger ephemeral PIN while SSE client is connected.
    let trigger_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        http_request(addr, "POST", "/demo/scenarios/ephemeral-pin", None, None).await
    });

    // Read SSE chunks until we observe both a retained Thing event and the live ephemeral `pin.entry@1`.
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut saw_connected = false;
    let mut saw_model_y = false;
    let mut saw_ephemeral_pin = false;

    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf);
                if text.contains("\"type\":\"connected\"") {
                    saw_connected = true;
                }
                if text.contains("/cars/model-y") && text.contains("battery@1") {
                    saw_model_y = true;
                }
                if text.contains("/rooms/entry/keypad") && text.contains("pin.entry@1") {
                    saw_ephemeral_pin = true;
                }
                if saw_connected && saw_model_y && saw_ephemeral_pin {
                    break;
                }
            }
            _ => {}
        }
    }

    let pin_resp = trigger_task.await.unwrap();
    assert_eq!(pin_resp.status, 200);
    assert!(saw_connected, "expected StreamControl::Connected on SSE");
    assert!(saw_model_y, "expected retained /cars/model-y battery@1 on SSE");
    assert!(
        saw_ephemeral_pin,
        "expected live ephemeral pin.entry@1 delivered to authorized human SSE display"
    );
    assert_eq!(app.recorder_telemetry().ephemeral_received, 0);
    assert_eq!(app.jarvis_telemetry().ephemeral_received, 0);

    app.shutdown();
}
