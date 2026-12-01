//! End-to-end HTTP + SSE integration tests for `totem-server` running strictly as
//! a supervised `Adapter` over `totem-core`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantAskPayload, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Supervisor,
};
use totem_protocol::{
    openapi_spec, ApprovalDecisionRequest, EmitEventRequest, EventFrame, GrantsResponse,
    HealthResponse, PathsResponse, RequestResponse, SchemasResponse, StreamControl,
    SubmitRequestBody,
};
use totem_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn pg(raw: &str) -> PathGlob {
    PathGlob::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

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

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
    );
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

async fn start_test_server(bus: &Arc<EventBus>) -> (Arc<Supervisor>, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(ServerAdapter::with_listener(listener).unwrap());
    let supervisor = Supervisor::new(Arc::clone(bus));
    supervisor.start_root_adapter(server).unwrap();
    // Brief yield for axum::serve to begin accepting connections.
    tokio::time::sleep(Duration::from_millis(25)).await;
    (supervisor, addr)
}

#[tokio::test]
async fn server_health_openapi_auth_discovery_emit_and_request() {
    let bus = EventBus::new("bus-http-e2e");
    let (supervisor, addr) = start_test_server(&bus).await;

    // 1. Public endpoints: /v1/health & /v1/openapi.json
    let health_resp = http_request(addr, "GET", "/v1/health", None, None).await;
    assert_eq!(health_resp.status, 200);
    let health: HealthResponse = serde_json::from_str(&health_resp.body).unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.bus_id.as_str(), "bus-http-e2e");
    assert!(health.adapters_running >= 1);

    let spec_resp = http_request(addr, "GET", "/v1/openapi.json", None, None).await;
    assert_eq!(spec_resp.status, 200);
    let live_spec: Value = serde_json::from_str(&spec_resp.body).unwrap();
    assert_eq!(live_spec, openapi_spec());

    // 2. Missing auth -> 401
    let unauth = http_request(addr, "GET", "/v1/paths", None, None).await;
    assert_eq!(unauth.status, 401);

    // 3. Register two Things & schemas, give client grants ONLY on /public/**.
    let reading_s = schema("reading@1");
    let secret_s = schema("secret.reading@1");
    let cmd_s = schema("unit.cmd@1");
    bus.schemas()
        .register(Schema::new(reading_s.clone(), json!({})).with_retained(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(secret_s.clone(), json!({})))
        .unwrap();
    bus.schemas()
        .register(Schema::new(cmd_s.clone(), json!({})))
        .unwrap();

    let pub_tid = bus
        .paths()
        .register(
            p("/public/node-1"),
            vec![reading_s.clone()],
            vec![cmd_s.clone()],
        )
        .unwrap();
    let _priv_tid = bus
        .paths()
        .register(p("/private/node-2"), vec![secret_s.clone()], vec![])
        .unwrap();

    let client = principal("/users/client-1");
    for (action, pat) in [
        (BusAction::Receive, SchemaPattern::Exact(reading_s.clone())),
        (BusAction::Emit, SchemaPattern::Exact(reading_s.clone())),
        (BusAction::Request, SchemaPattern::Exact(cmd_s.clone())),
    ] {
        bus.grants()
            .add_grant(Grant::new(
                client.clone(),
                action,
                GrantTarget::PathGlob(pg("/public/**")),
                pat,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }

    let token = bus
        .grants()
        .mint_stream_token(
            &client,
            GrantTarget::PathGlob(pg("/public/**")),
            SchemaPattern::Any,
            300,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    // 4. GET /v1/paths -> filtered to ONLY /public/node-1!
    let paths_resp = http_request(addr, "GET", "/v1/paths", Some(&token), None).await;
    assert_eq!(paths_resp.status, 200);
    let paths: PathsResponse = serde_json::from_str(&paths_resp.body).unwrap();
    assert_eq!(paths.paths.len(), 1);
    assert_eq!(paths.paths[0].primary_path, p("/public/node-1"));

    // 5. GET /v1/schemas -> only reading@1 & unit.cmd@1, NOT secret.reading@1!
    let schemas_resp = http_request(addr, "GET", "/v1/schemas", Some(&token), None).await;
    assert_eq!(schemas_resp.status, 200);
    let schemas: SchemasResponse = serde_json::from_str(&schemas_resp.body).unwrap();
    let names: Vec<&str> = schemas.schemas.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"reading@1"));
    assert!(names.contains(&"unit.cmd@1"));
    assert!(!names.contains(&"secret.reading@1"));

    // 6. GET /v1/grants -> returns client's own 3 grants.
    let grants_resp = http_request(addr, "GET", "/v1/grants", Some(&token), None).await;
    assert_eq!(grants_resp.status, 200);
    let grants: GrantsResponse = serde_json::from_str(&grants_resp.body).unwrap();
    assert_eq!(grants.principal, client);
    assert_eq!(grants.grants.len(), 3);

    // 7. POST /v1/events -> 202 Accepted on permitted path, 403 Forbidden on denied path.
    let emit_ok = http_request(
        addr,
        "POST",
        "/v1/events",
        Some(&token),
        Some(
            &serde_json::to_value(EmitEventRequest {
                thing_id: None,
                path: p("/public/node-1"),
                schema: reading_s.clone(),
                payload: json!({"v": 7}),
                origin: Origin::Human,
                caused_by: None,
                idempotency_key: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(emit_ok.status, 202);

    let emit_denied = http_request(
        addr,
        "POST",
        "/v1/events",
        Some(&token),
        Some(
            &serde_json::to_value(EmitEventRequest {
                thing_id: None,
                path: p("/private/node-2"),
                schema: secret_s,
                payload: json!({"v": 99}),
                origin: Origin::Human,
                caused_by: None,
                idempotency_key: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(emit_denied.status, 403);

    // 8. POST /v1/requests -> correlated response from owning backend adapter.
    let owner = principal("/adapters/unit-owner");
    for act in [BusAction::Receive, BusAction::Emit] {
        bus.grants()
            .add_grant(Grant::new(
                owner.clone(),
                act,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let owner_sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(pub_tid), SchemaPattern::Exact(cmd_s.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let bus_bg = Arc::clone(&bus);
    tokio::spawn(async move {
        if let Some(d) = owner_sub.recv().await {
            let reply = Event::response_to(
                &d.event,
                schema("unit.ack@1"),
                json!({"applied": d.event.payload["mode"]}),
                owner,
                Origin::Adapter,
            );
            let _ = bus_bg.emit(reply);
        }
    });

    let req_resp = http_request(
        addr,
        "POST",
        "/v1/requests",
        Some(&token),
        Some(
            &serde_json::to_value(SubmitRequestBody {
                thing_id: None,
                path: p("/public/node-1"),
                schema: cmd_s,
                payload: json!({"mode": "eco"}),
                deadline_ms: 1_500,
                origin: Origin::Human,
                caused_by: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(req_resp.status, 200);
    let rr: RequestResponse = serde_json::from_str(&req_resp.body).unwrap();
    assert!(matches!(rr.outcome.kind, EventKind::Response { .. }));
    assert_eq!(rr.outcome.payload["applied"], "eco");

    supervisor.shutdown_all();
}

#[tokio::test]
async fn sse_streams_events_and_terminates_immediately_on_grant_revocation() {
    let bus = EventBus::new("bus-sse-revoke");
    let (supervisor, addr) = start_test_server(&bus).await;

    let emitter = principal("/adapters/emitter");
    let watcher = principal("/users/watcher");
    let metric = schema("metric@1");

    bus.grants()
        .add_grant(Grant::new(
            emitter.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let watch_grant_id = bus
        .grants()
        .add_grant(Grant::new(
            watcher.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(pg("/live/**")),
            SchemaPattern::Exact(metric.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let tid = bus
        .paths()
        .register(p("/live/feed-1"), vec![metric.clone()], vec![])
        .unwrap();

    let bearer = bus
        .grants()
        .mint_stream_token(
            &watcher,
            GrantTarget::PathGlob(pg("/live/**")),
            SchemaPattern::Exact(metric.clone()),
            300,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    // Open a real TCP SSE connection to GET /v1/events.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /v1/events?path_glob=/live/**&schema=metric@1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {bearer}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    // Emit one live event, then revoke watcher's grant!
    let bus_bg = Arc::clone(&bus);
    let emitter_bg = emitter.clone();
    let metric_bg = metric.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        bus_bg
            .emit(Event::fact(
                tid,
                p("/live/feed-1"),
                metric_bg,
                json!({"n": 101}),
                emitter_bg,
                Origin::Adapter,
            ))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        // Revoke watcher's grant -> SSE stream MUST emit StreamControl::Revoked and close!
        bus_bg
            .grants()
            .revoke_grant(watch_grant_id, &PrincipalId::root())
            .unwrap();
    });

    // Read until the server closes the SSE stream after revocation (must finish quickly!).
    let mut collected = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut collected))
        .await
        .expect("SSE stream must close immediately upon grant revocation")
        .unwrap();

    let full = String::from_utf8_lossy(&collected);
    assert!(full.contains("200 OK"), "expected 200 OK, got:\n{full}");
    assert!(full.contains("text/event-stream"), "expected SSE content type");

    // Extract SSE `data: ...` payloads from the body.
    let (_, body) = full.split_once("\r\n\r\n").unwrap();
    let mut saw_connected = false;
    let mut saw_event_101 = false;
    let mut saw_revoked = false;

    for line in body.lines() {
        if let Some(data) = line.strip_prefix("data: ") {
            if let Ok(ctrl) = serde_json::from_str::<StreamControl>(data) {
                match ctrl {
                    StreamControl::Connected { .. } => saw_connected = true,
                    StreamControl::Revoked { .. } => saw_revoked = true,
                    _ => {}
                }
            } else if let Ok(frame) = serde_json::from_str::<EventFrame>(data) {
                if frame.event.payload["n"] == 101 {
                    saw_event_101 = true;
                }
            }
        }
    }

    assert!(saw_connected, "expected StreamControl::Connected in SSE:\n{body}");
    assert!(saw_event_101, "expected live EventFrame n=101 in SSE:\n{body}");
    assert!(saw_revoked, "expected StreamControl::Revoked on grant kill in SSE:\n{body}");

    // Old token MUST now be rejected with 401 on subsequent REST calls!
    let after_revoke = http_request(addr, "GET", "/v1/grants", Some(&bearer), None).await;
    assert_eq!(after_revoke.status, 401);

    supervisor.shutdown_all();
}

#[tokio::test]
async fn http_approvals_endpoint_enforces_payload_hash_and_resumes_suspended_request() {
    let bus = EventBus::new("bus-http-ask");
    let (supervisor, addr) = start_test_server(&bus).await;

    let agent = principal("/agents/caller");
    let root = PrincipalId::root();
    let owner = principal("/adapters/owner");
    let cmd = schema("critical.op@1");
    let tid = bus.paths().register(p("/zone/op-1"), vec![], vec![cmd.clone()]).unwrap();

    // Agent has Ask on tid.
    bus.grants()
        .add_grant(Grant::new(
            agent.clone(),
            BusAction::Request,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(cmd.clone()),
            GrantEffect::Ask,
            root.clone(),
        ))
        .unwrap();

    // Root & owner grants.
    for who in [&root, &owner] {
        for action in [BusAction::Emit, BusAction::Receive] {
            bus.grants()
                .add_grant(Grant::new(
                    who.clone(),
                    action,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ))
                .unwrap();
        }
    }

    // Owner answers approved requests.
    let owner_sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(cmd.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let bus_owner = Arc::clone(&bus);
    tokio::spawn(async move {
        if let Some(d) = owner_sub.recv().await {
            let _ = bus_owner.emit(Event::response_to(
                &d.event,
                schema("critical.done@1"),
                json!({"done": true}),
                owner,
                Origin::Adapter,
            ));
        }
    });

    // Root watches grant.ask@1.
    let ask_sub = bus.subscribe(Route::new(
        root.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        ),
        DeliveryClass::Latest { capacity: 8 },
    ));

    let agent_tok = bus
        .grants()
        .mint_stream_token(&agent, GrantTarget::Thing(tid), SchemaPattern::Any, 300)
        .unwrap()
        .encode_bearer()
        .unwrap();
    let root_tok = bus
        .grants()
        .mint_stream_token(&root, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 300)
        .unwrap()
        .encode_bearer()
        .unwrap();

    // Submit HTTP POST /v1/requests in background (it suspends on Ask).
    let req_task = tokio::spawn(async move {
        http_request(
            addr,
            "POST",
            "/v1/requests",
            Some(&agent_tok),
            Some(
                &serde_json::to_value(SubmitRequestBody {
                    thing_id: None,
                    path: p("/zone/op-1"),
                    schema: cmd,
                    payload: json!({"step": "engage"}),
                    deadline_ms: 3_000,
                    origin: Origin::LlmDerived,
                    caused_by: None,
                })
                .unwrap(),
            ),
        )
        .await
    });

    // Capture grant.ask@1 payload.
    let ask_ev = tokio::time::timeout(Duration::from_secs(1), ask_sub.recv())
        .await
        .expect("grant.ask@1 expected")
        .unwrap();
    let ask: GrantAskPayload = serde_json::from_value(ask_ev.event.payload).unwrap();

    // 1. Tampered payload_hash via HTTP POST /v1/approvals/{id} -> 400 Bad Request!
    let bad = http_request(
        addr,
        "POST",
        &format!("/v1/approvals/{}", ask.approval_id),
        Some(&root_tok),
        Some(
            &serde_json::to_value(ApprovalDecisionRequest {
                correlation_id: ask.correlation_id,
                payload_hash: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
                expires_at: ask.expires_at,
                approved: true,
                reason: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(bad.status, 400);

    // 2. Valid approval via HTTP POST /v1/approvals/{id} -> 200 OK & unblocks request!
    let ok = http_request(
        addr,
        "POST",
        &format!("/v1/approvals/{}", ask.approval_id),
        Some(&root_tok),
        Some(
            &serde_json::to_value(ApprovalDecisionRequest {
                correlation_id: ask.correlation_id,
                payload_hash: ask.payload_hash,
                expires_at: ask.expires_at,
                approved: true,
                reason: Some("approved via HTTP".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(ok.status, 200);

    let req_reply = req_task.await.unwrap();
    assert_eq!(req_reply.status, 200);
    let rr: RequestResponse = serde_json::from_str(&req_reply.body).unwrap();
    assert!(matches!(rr.outcome.kind, EventKind::Response { .. }));
    assert_eq!(rr.outcome.payload["done"], true);

    supervisor.shutdown_all();
}
