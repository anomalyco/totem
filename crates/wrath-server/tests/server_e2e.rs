//! End-to-end HTTP + SSE integration tests for `wrath-server` running strictly as
//! a supervised `Adapter` over `wrath-core`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantAskPayload, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, Schema,
    SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use wrath_protocol::{
    openapi_spec, ApprovalDecisionRequest, ApprovalsResponse, EmitEventRequest, EventFrame, GrantsResponse,
    HealthResponse, PathsResponse, RequestResponse, SchemasResponse, StreamControl,
    SubmitRequestBody,
};
use wrath_server::ServerAdapter;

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
    // One round trip proves the router is built, so the server's own standing routes (the
    // approval watch) already count in `bus.route_count()` before a test takes its baseline.
    let hub = http_request(addr, "GET", "/v1/hub", None, None).await;
    assert_eq!(hub.status, 200, "server did not come up: {}", hub.body);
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
    let ack_s = schema("unit.ack@1");
    bus.schemas()
        .register(Schema::new(reading_s.clone(), json!({})).with_retained(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(secret_s.clone(), json!({})))
        .unwrap();
    bus.schemas()
        .register(Schema::new(cmd_s.clone(), json!({})))
        .unwrap();
    bus.schemas()
        .register(Schema::new(ack_s.clone(), json!({})))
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
    bus.grants().register_principal(
        client.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    for (action, pat) in [
        (BusAction::Receive, SchemaPattern::Exact(reading_s.clone())),
        (BusAction::Receive, SchemaPattern::Exact(ack_s.clone())),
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

    // 5. GET /v1/schemas -> only reading@1, unit.cmd@1, unit.ack@1, NOT secret.reading@1!
    let schemas_resp = http_request(addr, "GET", "/v1/schemas", Some(&token), None).await;
    assert_eq!(schemas_resp.status, 200);
    let schemas: SchemasResponse = serde_json::from_str(&schemas_resp.body).unwrap();
    let names: Vec<&str> = schemas.schemas.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"reading@1"));
    assert!(names.contains(&"unit.cmd@1"));
    assert!(names.contains(&"unit.ack@1"));
    assert!(!names.contains(&"secret.reading@1"));

    // 6. GET /v1/grants -> returns client's own 4 grants.
    let grants_resp = http_request(addr, "GET", "/v1/grants", Some(&token), None).await;
    assert_eq!(grants_resp.status, 200);
    let grants: GrantsResponse = serde_json::from_str(&grants_resp.body).unwrap();
    assert_eq!(grants.principal, client);
    assert_eq!(grants.grants.len(), 4);

    // 7. POST /v1/events -> 202 Accepted on permitted path, 403 Forbidden on denied path.
    let emit_ok = http_request(
        addr,
        "POST",
        "/v1/events",
        Some(&token),
        Some(
            &serde_json::to_value(EmitEventRequest {
                path: p("/public/node-1"),
                schema: reading_s.clone(),
                payload: json!({"v": 7}),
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
                path: p("/private/node-2"),
                schema: secret_s,
                payload: json!({"v": 99}),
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
                ack_s,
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
                path: p("/public/node-1"),
                schema: cmd_s,
                payload: json!({"mode": "eco"}),
                deadline_ms: 1_500,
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
    bus.schemas()
        .register(Schema::new(metric.clone(), json!({})))
        .unwrap();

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
    let routes_before_sse = bus.route_count();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /v1/events?path_glob=/live/**&schema=metric@1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {bearer}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    // Wait until SSE route attaches, emit one live event, then revoke watcher's grant!
    let bus_bg = Arc::clone(&bus);
    let emitter_bg = emitter.clone();
    let metric_bg = metric.clone();
    tokio::spawn(async move {
        while bus_bg.route_count() <= routes_before_sse {
            tokio::task::yield_now().await;
        }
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
        // Brief yield so the SSE writer task dequeues and writes event 101 before revocation.
        tokio::time::sleep(Duration::from_millis(20)).await;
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
    bus.grants().set_policy_active(true);
    let (supervisor, addr) = start_test_server(&bus).await;

    let agent = principal("/agents/caller");
    let root = PrincipalId::root();
    let owner = principal("/adapters/owner");
    let cmd = schema("critical.op@1");
    let done = schema("critical.done@1");
    bus.schemas()
        .register(Schema::new(cmd.clone(), json!({})))
        .unwrap();
    bus.schemas()
        .register(Schema::new(done.clone(), json!({})))
        .unwrap();
    let tid = bus.paths().register(p("/zone/op-1"), vec![], vec![cmd.clone()]).unwrap();

    bus.grants()
        .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);

    // Agent has Ask on tid and Receive for critical.done@1.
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
    bus.grants()
        .add_grant(Grant::new(
            agent.clone(),
            BusAction::Receive,
            GrantTarget::Thing(tid),
            SchemaPattern::Exact(done.clone()),
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();

    // Root (with Approve!) & owner grants.
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Approve] {
        bus.grants()
            .add_grant(Grant::new(
                root.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            ))
            .unwrap();
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                owner.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            ))
            .unwrap();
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
                done,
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
    let agent_list_tok = agent_tok.clone();
    let bystander = principal("/users/bystander");
    bus.grants()
        .add_grant(Grant::new(
            bystander.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();
    let bystander_tok = bus
        .grants()
        .mint_stream_token(&bystander, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 300)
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
                    path: p("/zone/op-1"),
                    schema: cmd,
                    payload: json!({"step": "engage"}),
                    deadline_ms: 3_000,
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

    // 0. A client that missed the live announcement still finds the approval, with exactly
    //    what it needs to answer it; a principal that may neither approve nor asked sees nothing.
    let listed = http_request(addr, "GET", "/v1/approvals", Some(&root_tok), None).await;
    assert_eq!(listed.status, 200, "{}", listed.body);
    let listed: ApprovalsResponse = serde_json::from_str(&listed.body).unwrap();
    assert_eq!(listed.approvals.len(), 1, "{listed:?}");
    let pending = &listed.approvals[0];
    assert_eq!(pending.id, ask.approval_id);
    assert_eq!(pending.device_path, p("/zone/op-1"));
    assert_eq!(pending.device_name, "Op 1");
    assert_eq!(pending.action, "Change critical op");
    assert_eq!(pending.requested_by, "Caller");
    assert_eq!(pending.payload_hash, ask.payload_hash);
    assert_eq!(pending.correlation_id, ask.correlation_id);
    assert_eq!(pending.expires_ms, ask.expires_at.timestamp_millis());
    // The hub received this request itself, so the listing says exactly what would change:
    // enough to allow it after a reconnect, not only deny it.
    assert_eq!(pending.payload, Some(json!({"step": "engage"})));
    assert_eq!(pending.change.as_deref(), Some("Set step to engage"));

    let restricted = bus.grants()
        .mint_stream_token(&root, GrantTarget::PathGlob(PathGlob::new("/other/**").unwrap()), SchemaPattern::Any, 300)
        .unwrap().encode_bearer().unwrap();
    let view = http_request(addr, "GET", "/v1/approvals", Some(&restricted), None).await;
    let view: ApprovalsResponse = serde_json::from_str(&view.body).unwrap();
    assert!(view.approvals.is_empty(), "out-of-scope HTTP payload: {view:?}");

    let agent_view = http_request(addr, "GET", "/v1/approvals", Some(&agent_list_tok), None).await;
    let agent_view: ApprovalsResponse = serde_json::from_str(&agent_view.body).unwrap();
    assert_eq!(agent_view.approvals.len(), 1, "the requester sees its own pending change");

    let bystander_view =
        http_request(addr, "GET", "/v1/approvals", Some(&bystander_tok), None).await;
    let bystander_view: ApprovalsResponse = serde_json::from_str(&bystander_view.body).unwrap();
    assert!(bystander_view.approvals.is_empty(), "{bystander_view:?}");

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

    // An answered approval is no longer listed.
    let after = http_request(addr, "GET", "/v1/approvals", Some(&root_tok), None).await;
    let after: ApprovalsResponse = serde_json::from_str(&after.body).unwrap();
    assert!(after.approvals.is_empty(), "{after:?}");

    supervisor.shutdown_all();
}

#[tokio::test]
async fn http_security_regressions_c1_c3_c4_c5_h5_m3_m8() {
    let bus = EventBus::new("bus-http-sec");
    bus.grants().set_policy_active(true);
    let (supervisor, addr) = start_test_server(&bus).await;

    let root = PrincipalId::root();
    let agent = principal("/agents/http-agent");
    let human_no_approve = principal("/users/observer");
    let owner = principal("/adapters/owner");

    bus.grants()
        .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    bus.grants().register_principal(
        human_no_approve.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );

    let note_s = schema("note@1");
    let pin_s = schema("pin.code@1");
    let op_s = schema("vault.op@1");
    bus.schemas()
        .register(Schema::new(note_s.clone(), json!({})))
        .unwrap();
    bus.schemas()
        .register(Schema::new(pin_s.clone(), json!({})).with_ephemeral(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(op_s.clone(), json!({})))
        .unwrap();

    let pub_tid = bus
        .paths()
        .register(p("/public/a"), vec![note_s.clone(), pin_s.clone()], vec![op_s.clone()])
        .unwrap();
    let _priv_tid = bus
        .paths()
        .register(p("/private/b"), vec![note_s.clone()], vec![])
        .unwrap();

    // Grant agent broad Emit/Receive/Request (Ask on op_s).
    for action in [BusAction::Emit, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                agent.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            ))
            .unwrap();
    }
    bus.grants()
        .add_grant(Grant::new(
            agent.clone(),
            BusAction::Request,
            GrantTarget::Thing(pub_tid),
            SchemaPattern::Exact(op_s.clone()),
            GrantEffect::Ask,
            root.clone(),
        ))
        .unwrap();
    // Also give human_no_approve Receive (no Approve!) and owner/root full grants.
    bus.grants()
        .add_grant(Grant::new(
            human_no_approve.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();
    for who in [&root, &owner] {
        for action in [BusAction::Emit, BusAction::Receive, BusAction::Approve] {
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

    // Mint a token scoped strictly to /public/** for agent (M8).
    let agent_scoped_tok = bus
        .grants()
        .mint_stream_token(
            &agent,
            GrantTarget::PathGlob(pg("/public/**")),
            SchemaPattern::Any,
            300,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();
    let human_no_approve_tok = bus
        .grants()
        .mint_stream_token(
            &human_no_approve,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            300,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    // C1 + C4: Agent posts JSON containing forged `thing_id` and `origin: "human"`.
    // Server ignores unknown fields, resolves real pub_tid, and bus stamps Origin::LlmDerived!
    let watch_sub = bus.subscribe(Route::new(
        root.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(pub_tid), SchemaPattern::Exact(note_s.clone())),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let spoof_emit = http_request(
        addr,
        "POST",
        "/v1/events",
        Some(&agent_scoped_tok),
        Some(&json!({
            "thing_id": {"id": uuid::Uuid::now_v7(), "generation": 99},
            "path": "/public/a",
            "schema": "note@1",
            "payload": {"hello": "world"},
            "origin": "human"
        })),
    )
    .await;
    assert_eq!(spoof_emit.status, 202);
    let delivered = watch_sub.try_recv().unwrap();
    assert_eq!(delivered.event.thing_id, pub_tid);
    assert_eq!(delivered.event.provenance().origin, Origin::LlmDerived);
    assert!(delivered.event.provenance().llm_derived);

    // C5: Unregistered schema rejected with 400!
    let unreg_resp = http_request(
        addr,
        "POST",
        "/v1/events",
        Some(&agent_scoped_tok),
        Some(&json!({
            "path": "/public/a",
            "schema": "does.not.exist@1",
            "payload": {}
        })),
    )
    .await;
    assert_eq!(unreg_resp.status, 400);

    // M8: Token scoped to /public/** gets 403 Forbidden on /private/b emit AND /private/** SSE!
    let oos_emit = http_request(
        addr,
        "POST",
        "/v1/events",
        Some(&agent_scoped_tok),
        Some(&json!({
            "path": "/private/b",
            "schema": "note@1",
            "payload": {}
        })),
    )
    .await;
    assert_eq!(oos_emit.status, 403);
    let oos_sse = http_request(
        addr,
        "GET",
        "/v1/events?path_glob=/private/**",
        Some(&agent_scoped_tok),
        None,
    )
    .await;
    assert_eq!(oos_sse.status, 403);

    // M3: Emit with caused_by pointing to a hop-0 event -> 400 loop_detected (never resets to 16)!
    let mut hop1 = Event::fact(
        pub_tid,
        p("/public/a"),
        note_s.clone(),
        json!({"hop": 1}),
        owner.clone(),
        Origin::Adapter,
    );
    hop1.causality = wrath_core::Causality::with_hops(1);
    let hop1_id = bus.emit(hop1).unwrap(); // dispatched with remaining_hop_count = 0
    let loop_resp = http_request(
        addr,
        "POST",
        "/v1/events",
        Some(&agent_scoped_tok),
        Some(&json!({
            "path": "/public/a",
            "schema": "note@1",
            "payload": {"hop": 2},
            "caused_by": hop1_id
        })),
    )
    .await;
    assert_eq!(loop_resp.status, 400);
    assert!(loop_resp.body.contains("loop_detected"));

    // C5 + H5: Agent connects to SSE trying `?subscriber_class=standard`, receives NO ephemeral pin.code@1,
    // AND disconnecting the SSE socket drops the route immediately!
    let routes_before_sse = bus.route_count();
    {
        let mut sse_stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /v1/events?path_glob=/public/**&subscriber_class=standard HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {agent_scoped_tok}\r\nAccept: text/event-stream\r\n\r\n"
        );
        sse_stream.write_all(req.as_bytes()).await.unwrap();
        sse_stream.flush().await.unwrap();

        // Wait until SSE route is attached.
        while bus.route_count() <= routes_before_sse {
            tokio::task::yield_now().await;
        }

        // Emit an ephemeral pin.code@1 event AND a normal note@1 event.
        bus.emit(Event::fact(
            pub_tid,
            p("/public/a"),
            pin_s,
            json!({"pin": "secret-4242"}),
            owner.clone(),
            Origin::Adapter,
        ))
        .unwrap();
        bus.emit(Event::fact(
            pub_tid,
            p("/public/a"),
            note_s,
            json!({"marker": "after-pin"}),
            owner,
            Origin::Adapter,
        ))
        .unwrap();

        // Read SSE chunks until we see "after-pin"; verify "secret-4242" NEVER appeared!
        let mut buf = vec![0u8; 4096];
        let mut seen = String::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !seen.contains("after-pin") {
                let n = sse_stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                seen.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        })
        .await
        .expect("expected normal note@1 event over SSE");
        assert!(
            !seen.contains("secret-4242"),
            "ephemeral pin.code@1 MUST NOT leak to Agent over SSE even with ?subscriber_class=standard!"
        );
    }
    // sse_stream was dropped -> server detects tx.closed() and unregisters route immediately!
    tokio::time::timeout(Duration::from_secs(2), async {
        while bus.route_count() > routes_before_sse {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("H5: SSE disconnect must drop route immediately");

    // C3 + H5: Huge deadline_ms = u64::MAX on Ask does not panic, AND self-approval / non-approver get 403!
    let ask_sub = bus.subscribe(Route::new(
        root.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(SchemaName::grant_ask()),
        ),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let agent_tok_bg = agent_scoped_tok.clone();
    let req_task = tokio::spawn(async move {
        http_request(
            addr,
            "POST",
            "/v1/requests",
            Some(&agent_tok_bg),
            Some(&json!({
                "path": "/public/a",
                "schema": "vault.op@1",
                "payload": {"step": 1},
                "deadline_ms": u64::MAX
            })),
        )
        .await
    });

    let ask_ev = tokio::time::timeout(Duration::from_secs(1), ask_sub.recv())
        .await
        .expect("grant.ask@1 expected")
        .unwrap();
    let ask: GrantAskPayload = serde_json::from_value(ask_ev.event.payload).unwrap();

    // Agent trying to approve its own Ask via HTTP -> 403 Forbidden!
    let self_app = http_request(
        addr,
        "POST",
        &format!("/v1/approvals/{}", ask.approval_id),
        Some(&agent_scoped_tok),
        Some(
            &serde_json::to_value(ApprovalDecisionRequest {
                correlation_id: ask.correlation_id,
                payload_hash: ask.payload_hash.clone(),
                expires_at: ask.expires_at,
                approved: true,
                reason: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(self_app.status, 403);

    // Human lacking BusAction::Approve trying to approve via HTTP -> 403 Forbidden!
    let no_grant_app = http_request(
        addr,
        "POST",
        &format!("/v1/approvals/{}", ask.approval_id),
        Some(&human_no_approve_tok),
        Some(
            &serde_json::to_value(ApprovalDecisionRequest {
                correlation_id: ask.correlation_id,
                payload_hash: ask.payload_hash.clone(),
                expires_at: ask.expires_at,
                approved: true,
                reason: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(no_grant_app.status, 403);

    // Cleanly deny via root so req_task finishes immediately.
    let root_tok = bus
        .grants()
        .mint_stream_token(&root, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 300)
        .unwrap()
        .encode_bearer()
        .unwrap();
    let deny_ok = http_request(
        addr,
        "POST",
        &format!("/v1/approvals/{}", ask.approval_id),
        Some(&root_tok),
        Some(
            &serde_json::to_value(ApprovalDecisionRequest {
                correlation_id: ask.correlation_id,
                payload_hash: ask.payload_hash,
                expires_at: ask.expires_at,
                approved: false,
                reason: Some("denied in test".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(deny_ok.status, 200);
    // The waiting request ends refused: 403 in the error envelope, never a 200.
    let final_req = req_task.await.unwrap();
    assert_eq!(final_req.status, 403);
    assert!(final_req.body.contains("\"not_allowed\""), "{}", final_req.body);

    supervisor.shutdown_all();
}

#[tokio::test]
async fn root_bearer_auth_and_slow_reliable_sse_never_breaks_http_emits_or_requests() {
    let bus = EventBus::new("bus-r2-http");
    let root = PrincipalId::root();
    let owner = principal("/adapters/owner");
    let slow_client = principal("/users/slow-sse");

    let state_s = schema("unit.state@1");
    let cmd_s = schema("unit.cmd@1");
    let ack_s = schema("unit.ack@1");
    bus.schemas()
        .register(Schema::new(state_s.clone(), json!({})).with_retained(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(cmd_s.clone(), json!({})))
        .unwrap();
    bus.schemas()
        .register(Schema::new(ack_s.clone(), json!({})))
        .unwrap();
    let tid = bus
        .paths()
        .register(
            p("/zone/unit-1"),
            vec![state_s.clone(), ack_s.clone()],
            vec![cmd_s.clone()],
        )
        .unwrap();

    for action in [
        BusAction::Emit,
        BusAction::Receive,
        BusAction::Request,
        BusAction::Approve,
    ] {
        bus.grants()
            .add_grant(Grant::new(
                root.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            ))
            .unwrap();
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                owner.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            ))
            .unwrap();
    }
    bus.grants()
        .add_grant(Grant::new(
            slow_client.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(pg("/zone/**")),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();

    // Provision a CSPRNG root token with --print-root-token flag and attach via with_root_bearer.
    let provisioned = wrath_server::provision_root_token(None, None, true).unwrap();
    let root_cap = bus
        .grants()
        .mint_stream_token(
            &root,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            300,
        )
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(
        ServerAdapter::with_listener(listener)
            .unwrap()
            .with_root_bearer(&provisioned.token, root_cap),
    );
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(server).unwrap();
    tokio::task::yield_now().await;

    // 1. Provisioned root token works on authenticated endpoints; wrong bearer gets 401.
    let ok_grants = http_request(addr, "GET", "/v1/grants", Some(&provisioned.token), None).await;
    assert_eq!(ok_grants.status, 200);
    let bad_grants = http_request(
        addr,
        "GET",
        "/v1/grants",
        Some("wrong_root_token_0123456789abcdef0123456789"),
        None,
    )
    .await;
    assert_eq!(bad_grants.status, 401);

    // 2. Connect a slow SSE subscriber with `?delivery=reliable&capacity=1` that NEVER reads!
    let slow_tok = bus
        .grants()
        .mint_stream_token(
            &slow_client,
            GrantTarget::PathGlob(pg("/zone/**")),
            SchemaPattern::Any,
            300,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();
    let routes_before_sse = bus.route_count();
    let mut slow_stream = TcpStream::connect(addr).await.unwrap();
    let sse_req = format!(
        "GET /v1/events?path_glob=/zone/**&delivery=reliable&capacity=1&include_retained=false HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {slow_tok}\r\nAccept: text/event-stream\r\n\r\n"
    );
    slow_stream.write_all(sse_req.as_bytes()).await.unwrap();
    slow_stream.flush().await.unwrap();
    while bus.route_count() <= routes_before_sse {
        tokio::task::yield_now().await;
    }

    // Flood 30 events over HTTP while slow_stream never reads -> EVERY POST MUST return 202!
    for i in 0..30 {
        let emit_res = http_request(
            addr,
            "POST",
            "/v1/events",
            Some(&provisioned.token),
            Some(
                &serde_json::to_value(EmitEventRequest {
                    path: p("/zone/unit-1"),
                    schema: state_s.clone(),
                    payload: json!({ "n": i }),
                    caused_by: None,
                    idempotency_key: None,
                })
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(
            emit_res.status, 202,
            "N1: slow reliable SSE subscriber must not break HTTP emits (iter {i})"
        );
    }

    // Owner responds to HTTP request while slow_stream is still unread -> MUST return 200 Response!
    let owner_sub = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(tid), SchemaPattern::Exact(cmd_s.clone())),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let bus_bg = Arc::clone(&bus);
    tokio::spawn(async move {
        if let Some(d) = owner_sub.recv().await {
            let _ = bus_bg.emit(Event::response_to(
                &d.event,
                ack_s,
                json!({"ok": true}),
                owner,
                Origin::Adapter,
            ));
        }
    });

    let req_res = http_request(
        addr,
        "POST",
        "/v1/requests",
        Some(&provisioned.token),
        Some(
            &serde_json::to_value(SubmitRequestBody {
                path: p("/zone/unit-1"),
                schema: cmd_s,
                payload: json!({"op": "check"}),
                deadline_ms: 1_500,
                caused_by: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(req_res.status, 200);
    let rr: RequestResponse = serde_json::from_str(&req_res.body).unwrap();
    assert!(matches!(rr.outcome.kind, EventKind::Response { .. }));
    assert_eq!(rr.outcome.payload["ok"], true);

    drop(slow_stream);
    supervisor.shutdown_all();
}

#[tokio::test]
async fn sse_retained_burst_over_200_events_never_lags_or_drops() {
    let bus = EventBus::new("bus-sse-retained-burst");
    let (supervisor, addr) = start_test_server(&bus).await;

    let emitter = principal("/adapters/home-bridge");
    let watcher = principal("/users/dashboard");
    let state_s = schema("state@1");
    let switch_s = schema("switch@1");
    bus.schemas()
        .register(Schema::new(state_s.clone(), json!({})).with_retained(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(switch_s.clone(), json!({})).with_retained(true))
        .unwrap();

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
    bus.grants()
        .add_grant(Grant::new(
            watcher.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(pg("/home/**")),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    // Seed 110 Things × 2 retained schemas = 220 retained events (well above the old 64 cap!).
    let thing_count = 110usize;
    let expected_retained = thing_count * 2;
    for i in 0..thing_count {
        let path = p(&format!("/home/room_{}/device_{i}", i % 10));
        let tid = bus
            .paths()
            .register(path.clone(), vec![switch_s.clone(), state_s.clone()], vec![])
            .unwrap();
        bus.emit(Event::fact(
            tid,
            path.clone(),
            switch_s.clone(),
            json!({ "on": i % 2 == 0 }),
            emitter.clone(),
            Origin::Adapter,
        ))
        .unwrap();
        bus.emit(Event::fact(
            tid,
            path,
            state_s.clone(),
            json!({ "index": i }),
            emitter.clone(),
            Origin::Adapter,
        ))
        .unwrap();
    }

    let bearer = bus
        .grants()
        .mint_stream_token(
            &watcher,
            GrantTarget::PathGlob(pg("/home/**")),
            SchemaPattern::Any,
            300,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    // Test both default SSE query (no capacity param) and an explicitly small capacity=32
    // with include_retained=true (enforced minimum 4_096 so retained burst never drops!).
    for query in [
        "/v1/events?path_glob=/home/**",
        "/v1/events?path_glob=/home/**&capacity=32&include_retained=true",
    ] {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET {query} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\nAccept: text/event-stream\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut received_frames = 0usize;
        let mut saw_connected = false;
        let mut saw_lagged = false;
        let mut pending = String::new();
        let mut headers_done = false;
        let mut buf = vec![0u8; 8192];

        tokio::time::timeout(Duration::from_secs(5), async {
            while received_frames < expected_retained {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0, "SSE stream closed early after {received_frames} frames");
                pending.push_str(&String::from_utf8_lossy(&buf[..n]));

                if !headers_done {
                    if let Some((_, rest)) = pending.split_once("\r\n\r\n") {
                        pending = rest.to_string();
                        headers_done = true;
                    } else {
                        continue;
                    }
                }

                while let Some(pos) = pending.find('\n') {
                    let line = pending[..pos].trim_end_matches('\r').to_string();
                    pending.drain(..=pos);
                    if let Some(data) = line.strip_prefix("data: ") {
                        if let Ok(ctrl) = serde_json::from_str::<StreamControl>(data) {
                            match ctrl {
                                StreamControl::Connected { .. } => saw_connected = true,
                                StreamControl::Lagged { .. } => saw_lagged = true,
                                _ => {}
                            }
                        } else if serde_json::from_str::<EventFrame>(data).is_ok() {
                            received_frames += 1;
                        }
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for {expected_retained} retained SSE events on {query}; received {received_frames}"
            )
        });

        assert!(saw_connected, "expected StreamControl::Connected on {query}");
        assert!(
            !saw_lagged,
            "initial retained burst of {expected_retained} events MUST NOT emit StreamControl::Lagged on {query}"
        );
        assert_eq!(received_frames, expected_retained);
        drop(stream);
    }

    supervisor.shutdown_all();
}

/// BUG-5: a healthy SSE stream MUST survive (a) an unrelated principal's grant revocation,
/// (b) an unrelated adapter starting/stopping, and (c) its own short-lived capability token
/// expiring — and MUST still terminate immediately when its OWN grant is revoked.
#[tokio::test]
async fn sse_stream_survives_unrelated_grant_changes_and_own_token_ttl() {
    let bus = EventBus::new("bus-sse-isolation");
    let (supervisor, addr) = start_test_server(&bus).await;

    let emitter = principal("/adapters/emitter");
    let alice = principal("/users/alice");
    let bob = principal("/users/bob");
    let metric = schema("metric@1");
    bus.schemas()
        .register(Schema::new(metric.clone(), json!({})))
        .unwrap();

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
    let alice_grant_id = bus
        .grants()
        .add_grant(Grant::new(
            alice.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(pg("/live/**")),
            SchemaPattern::Exact(metric.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let bob_grant_id = bus
        .grants()
        .add_grant(Grant::new(
            bob.clone(),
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

    // 1-second TTL token: the stream MUST outlive it.
    let bearer = bus
        .grants()
        .mint_stream_token(
            &alice,
            GrantTarget::PathGlob(pg("/live/**")),
            SchemaPattern::Exact(metric.clone()),
            1,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    let routes_before_sse = bus.route_count();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /v1/events?path_glob=/live/**&schema=metric@1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {bearer}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    // Wait until the SSE route attaches.
    while bus.route_count() <= routes_before_sse {
        tokio::task::yield_now().await;
    }

    let bus_bg = Arc::clone(&bus);
    let emitter_bg = emitter.clone();
    let metric_bg = metric.clone();
    tokio::spawn(async move {
        let emit = |n: u64| {
            bus_bg.emit(Event::fact(
                tid,
                p("/live/feed-1"),
                metric_bg.clone(),
                json!({ "n": n }),
                emitter_bg.clone(),
                Origin::Adapter,
            ))
        };

        // 1. Unrelated principal's grant revoked.
        bus_bg
            .grants()
            .revoke_grant(bob_grant_id, &PrincipalId::root())
            .unwrap();
        emit(1).unwrap();

        // 2. Wait past the stream's own 1s token TTL, then emit again: the stream MUST still
        //    be alive and delivering.
        tokio::time::sleep(Duration::from_millis(1_400)).await;
        emit(2).unwrap();

        // 3. Give the writer time to flush n=2, then revoke Alice's OWN grant.
        tokio::time::sleep(Duration::from_millis(150)).await;
        bus_bg
            .grants()
            .revoke_grant(alice_grant_id, &PrincipalId::root())
            .unwrap();
    });

    let mut collected = Vec::new();
    tokio::time::timeout(Duration::from_secs(6), stream.read_to_end(&mut collected))
        .await
        .expect("SSE stream must close once Alice's OWN grant is revoked")
        .unwrap();

    let full = String::from_utf8_lossy(&collected);
    assert!(full.contains("200 OK"), "expected 200 OK, got:\n{full}");

    let (_, body) = full.split_once("\r\n\r\n").unwrap();
    let mut saw_connected = false;
    let mut saw_event_1 = false;
    let mut saw_event_2 = false;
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
                if frame.event.payload["n"] == 1 {
                    saw_event_1 = true;
                }
                if frame.event.payload["n"] == 2 {
                    saw_event_2 = true;
                }
            }
        }
    }

    assert!(saw_connected, "expected StreamControl::Connected in SSE:\n{body}");
    assert!(
        saw_event_1,
        "unrelated principal's grant revocation must not kick Alice's stream:\n{body}"
    );
    assert!(
        saw_event_2,
        "the stream's own token TTL expiring must not kick Alice's stream:\n{body}"
    );
    assert!(
        saw_revoked,
        "revoking Alice's OWN grant must still terminate her stream immediately:\n{body}"
    );

    supervisor.shutdown_all();
}

/// M8: `wrath-server` itself refuses the root bearer token on a request the hub tunnel stamped
/// as relayed, and accepts it on an ordinary local request. This is defence in depth: the tunnel
/// already refuses to forward the root token, so a 403 here means the guarantee does not depend
/// on the tunnel being correct.
#[tokio::test]
async fn the_root_bearer_token_is_refused_on_a_relayed_request_end_to_end() {
    let bus = EventBus::new("bus-m8-relayed-root");
    let root = PrincipalId::root();
    bus.schemas()
        .register(Schema::new(schema("unit.state@1"), json!({})).with_retained(true))
        .unwrap();
    bus.paths()
        .register(p("/zone/unit-1"), vec![schema("unit.state@1")], vec![])
        .unwrap();
    for action in [BusAction::Emit, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                root.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                root.clone(),
            ))
            .unwrap();
    }

    let provisioned = wrath_server::provision_root_token(None, None, true).unwrap();
    let root_cap = bus
        .grants()
        .mint_stream_token(
            &root,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            300,
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(
        ServerAdapter::with_listener(listener)
            .unwrap()
            .with_root_bearer(&provisioned.token, root_cap),
    );
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(server).unwrap();
    tokio::task::yield_now().await;

    // A local request with the root token works.
    let local = http_request(addr, "GET", "/v1/grants", Some(&provisioned.token), None).await;
    assert_eq!(local.status, 200, "local root token: {}", local.body);

    // The same token on a request stamped `X-Wrath-Transport: remote` is refused by the server.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "GET /v1/grants HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Authorization: Bearer {}\r\nX-Wrath-Transport: remote\r\nX-Wrath-Auth: remote\r\n\
         X-Wrath-Device-Key: ZGV2aWNlLWtleQ\r\n\r\n",
        provisioned.token
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, _rest) = text.split_once("\r\n\r\n").expect("valid HTTP response");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        status, 403,
        "the root bearer token must be refused on a relayed request, got {status}: {text}"
    );
    assert!(
        text.contains("root_token_over_relay"),
        "the refusal must name the reason: {text}"
    );

    supervisor.shutdown_all();
}

#[tokio::test]
async fn pending_approvals_use_device_name_fact_when_present() {
    let bus = EventBus::new("bus-approvals-device-names");
    bus.grants().set_policy_active(true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(ServerAdapter::with_listener(listener).unwrap());
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(server).unwrap();

    let owner = PrincipalId::new("/adapters/mock").unwrap();
    let family = PrincipalId::new("/principals/family").unwrap();
    bus.grants().register_principal(owner.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    bus.grants().register_principal(family.clone(), PrincipalKind::Human, SubscriberClass::Standard);

    let lock_schema = SchemaName::parse("lock@1").unwrap();
    let name_schema = SchemaName::parse("name@1").unwrap();
    bus.schemas()
        .register(
            Schema::new(lock_schema.clone(), json!({}))
                .with_retained(true)
                .with_safety(wrath_core::SafetyClass::Critical),
        )
        .unwrap();
    bus.schemas()
        .register(Schema::new(name_schema.clone(), json!({})).with_retained(true))
        .unwrap();

    let front_tid = bus
        .paths()
        .register_owned(
            p("/mock/lock"),
            vec![lock_schema.clone(), name_schema.clone()],
            vec![lock_schema.clone()],
            owner.clone(),
        )
        .unwrap();
    let back_tid = bus
        .paths()
        .register_owned(
            p("/mock/lock2"),
            vec![lock_schema.clone(), name_schema.clone()],
            vec![lock_schema.clone()],
            owner.clone(),
        )
        .unwrap();
    let unnamed_tid = bus
        .paths()
        .register_owned(
            p("/mock/side-gate"),
            vec![lock_schema.clone()],
            vec![lock_schema.clone()],
            owner.clone(),
        )
        .unwrap();

    for action in [BusAction::Emit, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                owner.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request, BusAction::Approve] {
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
    bus.grants()
        .add_grant(Grant::new(
            family.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            family.clone(),
            BusAction::Request,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(lock_schema.clone()),
            GrantEffect::Ask,
            PrincipalId::root(),
        ))
        .unwrap();

    // Publish retained state + name@1 facts for Front Door and Back Door; leave side-gate unnamed.
    for (tid, path, friendly) in [
        (front_tid, "/mock/lock", Some("Front Door")),
        (back_tid, "/mock/lock2", Some("Back Door")),
        (unnamed_tid, "/mock/side-gate", None),
    ] {
        bus.emit(Event::fact(
            tid,
            p(path),
            lock_schema.clone(),
            json!({ "locked": true }),
            owner.clone(),
            Origin::Adapter,
        ))
        .unwrap();
        if let Some(name) = friendly {
            bus.emit(Event::fact(
                tid,
                p(path),
                name_schema.clone(),
                json!({ "name": name }),
                owner.clone(),
                Origin::Adapter,
            ))
            .unwrap();
        }
    }

    // Keep a handler route subscribed so requests suspend on Ask rather than NoRoute.
    let _handler = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::new("/mock/**").unwrap()), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let ask_sub = bus.subscribe(Route::new(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Exact(SchemaName::grant_ask())),
        DeliveryClass::Latest { capacity: 16 },
    ));

    let root_tok = bus
        .grants()
        .mint_stream_token(&PrincipalId::root(), GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 300)
        .unwrap()
        .encode_bearer()
        .unwrap();
    let family_tok = bus
        .grants()
        .mint_stream_token(&family, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 300)
        .unwrap()
        .encode_bearer()
        .unwrap();

    let mut req_tasks = Vec::new();
    for path in ["/mock/lock", "/mock/lock2", "/mock/side-gate"] {
        let tok = family_tok.clone();
        let schema = lock_schema.clone();
        req_tasks.push(tokio::spawn(async move {
            http_request(
                addr,
                "POST",
                "/v1/requests",
                Some(&tok),
                Some(
                    &serde_json::to_value(SubmitRequestBody {
                        path: p(path),
                        schema,
                        payload: json!({ "locked": false }),
                        deadline_ms: 5_000,
                        caused_by: None,
                    })
                    .unwrap(),
                ),
            )
            .await
        }));
    }

    // Wait for all three grant.ask@1 events.
    for _ in 0..3 {
        tokio::time::timeout(Duration::from_secs(2), ask_sub.recv())
            .await
            .expect("grant.ask@1 expected")
            .unwrap();
    }

    let listed = http_request(addr, "GET", "/v1/approvals", Some(&root_tok), None).await;
    assert_eq!(listed.status, 200, "{}", listed.body);
    let listed: ApprovalsResponse = serde_json::from_str(&listed.body).unwrap();
    assert_eq!(listed.approvals.len(), 3, "{listed:?}");

    let by_path: std::collections::BTreeMap<String, String> = listed
        .approvals
        .iter()
        .map(|a| (a.device_path.as_str().to_owned(), a.device_name.clone()))
        .collect();
    assert_eq!(by_path.get("/mock/lock").map(String::as_str), Some("Front Door"));
    assert_eq!(by_path.get("/mock/lock2").map(String::as_str), Some("Back Door"));
    assert_eq!(by_path.get("/mock/side-gate").map(String::as_str), Some("Side Gate"));

    for task in req_tasks {
        task.abort();
    }
    supervisor.shutdown_all();
}

#[tokio::test]
async fn scoped_switch_access_includes_command_policy_but_cannot_probe_a_lock() {
    let bus = EventBus::new("scoped-policy");
    wrath_adapter_sdk::schemas::install_home_safety(&bus);
    let (supervisor, addr) = start_test_server(&bus).await;
    let agent = principal("/principals/scoped");
    bus.grants().register_household(agent.clone(), wrath_core::household::PrincipalRole::Agent);
    let switch = schema("switch@1");
    let power = schema("power@1");
    let lock = schema("lock@1");
    for name in [&switch, &power, &lock] {
        bus.schemas().register(Schema::new(name.clone(), json!({}))).unwrap();
    }
    let plug = p("/home/kitchen/plug");
    let id = bus.paths().register(plug.clone(), vec![switch.clone(), power], vec![switch.clone()]).unwrap();
    let door = p("/home/entry/door");
    bus.paths().register(door.clone(), vec![switch.clone()], vec![switch.clone(), lock]).unwrap();
    let scope = SchemaPattern::Exact(switch.clone());
    let all = GrantTarget::PathGlob(PathGlob::any());
    for action in [BusAction::Receive, BusAction::Request] {
        bus.grants().add_grant(Grant::new(agent.clone(), action, all.clone(), scope.clone(),
            GrantEffect::Allow, PrincipalId::root())).unwrap();
    }
    let token = bus.grants().mint_stream_token(&agent, all, scope.clone(), 300).unwrap().encode_bearer().unwrap();
    wrath_core::household::grant_owner_access(bus.grants()).unwrap();
    let device = bus.subscribe(Route::new(PrincipalId::root(), SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::Thing(id), scope), DeliveryClass::Latest { capacity: 8 }));

    let directory = http_request(addr, "GET", "/v1/devices?policy=true", Some(&token), None).await;
    assert_eq!(directory.status, 200, "{}", directory.body);
    let body: Value = serde_json::from_str(&directory.body).unwrap();
    assert_eq!(body["devices"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["policies"][0]["id"], json!(id.id));
    assert_eq!(body["policies"][0]["commands"][0]["plan"]["gate"]["gate"], "allow");
    let change = |path: &Path| json!({"path":path,"schema":switch,"payload":{"on":true}});
    let hidden = http_request(addr, "POST", "/v1/requests/preview", Some(&token), Some(&change(&door))).await;
    assert_eq!(hidden.status, 403);
    let request = change(&plug);
    let preview = http_request(addr, "POST", "/v1/requests/preview", Some(&token), Some(&request)).await;
    assert_eq!(preview.status, 200, "{}", preview.body);
    assert_eq!(serde_json::from_str::<Value>(&preview.body).unwrap()["gate"]["gate"], "allow");
    assert!(device.try_recv().is_none());
    let mut live = std::pin::pin!(http_request(addr, "POST", "/v1/requests", Some(&token), Some(&request)));
    let delivered = tokio::select! {
        result = &mut live => panic!("not delivered: {}", result.body),
        delivery = device.recv() => delivery.unwrap().event,
    };
    assert_eq!(delivered.emitter, agent);
    bus.emit(Event::response_to(&delivered, switch, json!({"on":true}), PrincipalId::root(), Origin::Human)).unwrap();
    assert_eq!(live.await.status, 200);
    supervisor.shutdown_all();
}
