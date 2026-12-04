//! End-to-end tests for `totem` CLI driving a real `totem-server` on an ephemeral port.

use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantAskPayload, GrantEffect,
    GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, Schema,
    SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use totem_protocol::{
    openapi_spec, ApprovalDecisionResponse, EmitEventResponse, EventFrame, GrantsResponse,
    HealthResponse, PathsResponse, RequestResponse, SchemasResponse,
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

fn totem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_totem")
}

async fn start_test_server(bus: &Arc<EventBus>) -> (Arc<Supervisor>, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(ServerAdapter::with_listener(listener).unwrap());
    let supervisor = Supervisor::new(Arc::clone(bus));
    supervisor.start_root_adapter(server).unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    (supervisor, addr)
}

#[tokio::test]
async fn cli_health_openapi_discovery_grants_emit_and_request_e2e() {
    let bus = EventBus::new("bus-cli-e2e");
    let (supervisor, addr) = start_test_server(&bus).await;
    let base_url = format!("http://{addr}");

    // 1. `totem health` (human + --json)
    let out = Command::new(totem_bin())
        .args(["--url", &base_url, "--json", "dev", "health"])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let health: HealthResponse = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.bus_id.as_str(), "bus-cli-e2e");
    assert!(health.adapters_running >= 1);

    let out_human = Command::new(totem_bin())
        .env("TOTEM_URL", &base_url)
        .args(["dev", "health"])
        .output()
        .await
        .unwrap();
    assert!(out_human.status.success());
    let human_text = String::from_utf8_lossy(&out_human.stdout);
    assert!(human_text.contains("bus-cli-e2e"));

    // 2. `totem openapi` prints the live OpenAPI 3.1 contract
    let out_openapi = Command::new(totem_bin())
        .args(["--url", &base_url, "dev", "openapi"])
        .output()
        .await
        .unwrap();
    assert!(out_openapi.status.success());
    let live_spec: Value = serde_json::from_slice(&out_openapi.stdout).unwrap();
    assert_eq!(live_spec, openapi_spec());

    // 3. Register Things, Schemas (including one with ANSI escape in description), and scoped Grants
    let reading_s = schema("reading@1");
    let hidden_s = schema("hidden.reading@1");
    let cmd_s = schema("unit.cmd@1");
    let ack_s = schema("unit.ack@1");
    bus.schemas()
        .register(
            Schema::new(reading_s.clone(), json!({}))
                .with_retained(true)
                .with_description("\x1b[31mSensor\x1b[0m \x1b]0;title\x07reading"),
        )
        .unwrap();
    bus.schemas()
        .register(Schema::new(hidden_s.clone(), json!({})))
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
            p("/zones/alpha/node-1"),
            vec![reading_s.clone()],
            vec![cmd_s.clone()],
        )
        .unwrap();
    let _priv_tid = bus
        .paths()
        .register(p("/zones/restricted/node-2"), vec![hidden_s.clone()], vec![])
        .unwrap();

    let operator = principal("/principals/operator-1");
    bus.grants().register_principal(
        operator.clone(),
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
                operator.clone(),
                action,
                GrantTarget::PathGlob(pg("/zones/alpha/**")),
                pat,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }

    let token = bus
        .grants()
        .mint_stream_token(
            &operator,
            GrantTarget::PathGlob(pg("/zones/alpha/**")),
            SchemaPattern::Any,
            300,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    // 4. `totem paths --json` (using TOTEM_URL + TOTEM_TOKEN env vars)
    let out_paths = Command::new(totem_bin())
        .env("TOTEM_URL", &base_url)
        .env("TOTEM_TOKEN", &token)
        .args(["--json", "dev", "paths"])
        .output()
        .await
        .unwrap();
    assert!(out_paths.status.success());
    let paths: PathsResponse = serde_json::from_slice(&out_paths.stdout).unwrap();
    assert_eq!(paths.paths.len(), 1);
    assert_eq!(paths.paths[0].primary_path, p("/zones/alpha/node-1"));

    // 5. `totem schemas` human output strips ANSI control sequences & `--json` returns filtered schemas
    let out_schemas_human = Command::new(totem_bin())
        .args(["--url", &base_url, "--token", &token, "dev", "schemas"])
        .output()
        .await
        .unwrap();
    assert!(out_schemas_human.status.success());
    let schemas_human_text = String::from_utf8_lossy(&out_schemas_human.stdout);
    assert!(schemas_human_text.contains("Sensor reading"));
    assert!(
        !schemas_human_text.contains('\x1b') && !schemas_human_text.contains('\x07'),
        "ANSI escapes must be stripped from CLI human output: {schemas_human_text:?}"
    );

    let out_schemas = Command::new(totem_bin())
        .args(["--url", &base_url, "--token", &token, "--json", "dev", "schemas"])
        .output()
        .await
        .unwrap();
    assert!(out_schemas.status.success());
    let schemas: SchemasResponse = serde_json::from_slice(&out_schemas.stdout).unwrap();
    let names: Vec<&str> = schemas.schemas.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"reading@1"));
    assert!(names.contains(&"unit.cmd@1"));
    assert!(names.contains(&"unit.ack@1"));
    assert!(!names.contains(&"hidden.reading@1"));

    // 6. `totem grants --json`
    let out_grants = Command::new(totem_bin())
        .args(["--url", &base_url, "--token", &token, "--json", "dev", "grants"])
        .output()
        .await
        .unwrap();
    assert!(out_grants.status.success());
    let grants: GrantsResponse = serde_json::from_slice(&out_grants.stdout).unwrap();
    assert_eq!(grants.principal, operator);
    assert_eq!(grants.grants.len(), 4);

    // 7. `totem emit` allowed vs denied
    let out_emit = Command::new(totem_bin())
        .args([
            "--url",
            &base_url,
            "--token",
            &token,
            "--json",
            "dev",
            "emit",
            "--path",
            "/zones/alpha/node-1",
            "--schema",
            "reading@1",
            "--payload",
            r#"{"temp":21.5}"#,
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_emit.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_emit.stderr)
    );
    let emitted: EmitEventResponse = serde_json::from_slice(&out_emit.stdout).unwrap();
    assert_ne!(emitted.event_id.0, uuid::Uuid::nil());

    let out_emit_denied = Command::new(totem_bin())
        .args([
            "--url",
            &base_url,
            "--token",
            &token,
            "dev",
            "emit",
            "--path",
            "/zones/restricted/node-2",
            "--schema",
            "hidden.reading@1",
            "--payload",
            r#"{"temp":99}"#,
        ])
        .output()
        .await
        .unwrap();
    assert!(!out_emit_denied.status.success());
    assert_eq!(out_emit_denied.status.code(), Some(4), "not allowed exits 4");
    let denied_text = String::from_utf8_lossy(&out_emit_denied.stderr);
    // The refusal says whom to ask, once (the hub's own sentence already does).
    assert_eq!(denied_text.matches("Ask the hub").count(), 1, "{denied_text}");

    // 8. `totem request` correlated response from owning adapter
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

    let out_req = Command::new(totem_bin())
        .args([
            "--url",
            &base_url,
            "--token",
            &token,
            "--json",
            "dev",
            "request",
            "--path",
            "/zones/alpha/node-1",
            "--schema",
            "unit.cmd@1",
            "--payload",
            r#"{"mode":"boost"}"#,
            "--timeout-ms",
            "2000",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out_req.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_req.stderr)
    );
    let rr: RequestResponse = serde_json::from_slice(&out_req.stdout).unwrap();
    assert!(matches!(rr.outcome.kind, EventKind::Response { .. }));
    assert_eq!(rr.outcome.payload["applied"], "boost");

    supervisor.shutdown_all();
}

#[tokio::test]
async fn cli_watch_streams_live_sse_events_and_handles_revocation() {
    let bus = EventBus::new("bus-cli-watch");
    let (supervisor, addr) = start_test_server(&bus).await;
    let base_url = format!("http://{addr}");

    let emitter = principal("/adapters/telemetry");
    let watcher = principal("/principals/watcher");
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
    let watch_grant = bus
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

    let token = bus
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

    let mut child = Command::new(totem_bin())
        .args([
            "--url",
            &base_url,
            "--token",
            &token,
            "--json",
            "dev",
            "watch",
            "--pattern",
            "/live/**",
            "--schema",
            "metric@1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stderr_reader = BufReader::new(child.stderr.take().unwrap());
    let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());

    // Wait deterministically for the initial `connected` control frame before emitting.
    let mut connected_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        stderr_reader.read_line(&mut connected_line),
    )
    .await
    .expect("timed out waiting for connected control frame")
    .unwrap();
    assert!(
        connected_line.contains("connected"),
        "expected connected control frame on stderr, got: {connected_line}"
    );

    // Emit one live event (including multi-byte UTF-8) and verify EventFrame NDJSON output.
    bus.emit(Event::fact(
        tid,
        p("/live/feed-1"),
        metric,
        json!({"seq": 42, "label": "温度€"}),
        emitter,
        Origin::Adapter,
    ))
    .unwrap();

    let mut event_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        stdout_reader.read_line(&mut event_line),
    )
    .await
    .expect("timed out waiting for live EventFrame")
    .unwrap();
    let frame: EventFrame = serde_json::from_str(event_line.trim()).unwrap();
    assert_eq!(frame.event.payload["seq"], 42);
    assert_eq!(frame.event.payload["label"], "温度€");

    // Revoke watcher's grant -> watch MUST receive `revoked` control frame and exit cleanly.
    bus.grants()
        .revoke_grant(watch_grant, &PrincipalId::root())
        .unwrap();

    let mut revoked_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        stderr_reader.read_line(&mut revoked_line),
    )
    .await
    .expect("timed out waiting for revoked control frame")
    .unwrap();
    assert!(
        revoked_line.contains("revoked"),
        "expected revoked control frame on stderr, got: {revoked_line}"
    );

    let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .expect("totem watch must exit cleanly on revocation")
        .unwrap();
    assert!(status.success(), "totem watch exited with {status}");

    supervisor.shutdown_all();
}

#[tokio::test]
async fn cli_approve_requires_confirmation_rejects_bad_hash_and_unblocks_with_yes() {
    let bus = EventBus::new("bus-cli-approve");
    bus.grants().set_policy_active(true);
    let (supervisor, addr) = start_test_server(&bus).await;
    let base_url = format!("http://{addr}");

    let agent = principal("/agents/operator-bot");
    let root = PrincipalId::root();
    let owner = principal("/adapters/op-owner");
    let cmd = schema("critical.op@1");
    let done = schema("critical.done@1");
    bus.schemas()
        .register(Schema::new(cmd.clone(), json!({})))
        .unwrap();
    bus.schemas()
        .register(Schema::new(done.clone(), json!({})))
        .unwrap();

    let tid = bus
        .paths()
        .register(p("/ops/unit-1"), vec![], vec![cmd.clone()])
        .unwrap();

    bus.grants()
        .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);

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
    for who in [&root, &owner] {
        for act in [BusAction::Emit, BusAction::Receive] {
            bus.grants()
                .add_grant(Grant::new(
                    who.clone(),
                    act,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    root.clone(),
                ))
                .unwrap();
        }
    }
    bus.grants()
        .add_grant(Grant::new(
            root.clone(),
            BusAction::Approve,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))
        .unwrap();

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
                json!({"executed": true}),
                owner,
                Origin::Adapter,
            ));
        }
    });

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
        .mint_stream_token(
            &root,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            300,
        )
        .unwrap()
        .encode_bearer()
        .unwrap();

    // Start suspended request via `totem request` in background.
    let url_clone = base_url.clone();
    let req_task = tokio::spawn(async move {
        Command::new(totem_bin())
            .args([
                "--url",
                &url_clone,
                "--token",
                &agent_tok,
                "--json",
                "dev",
                "request",
                "--path",
                "/ops/unit-1",
                "--schema",
                "critical.op@1",
                "--payload",
                r#"{"action":"engage"}"#,
                "--timeout-ms",
                "4000",
            ])
            .output()
            .await
            .unwrap()
    });

    let ask_ev = tokio::time::timeout(Duration::from_secs(2), ask_sub.recv())
        .await
        .expect("grant.ask@1 expected")
        .unwrap();
    let ask: GrantAskPayload = serde_json::from_value(ask_ev.event.payload).unwrap();

    // 1. Without `--yes`, answering `n` cancels without submitting approval and prints review details.
    let mut cancelled_child = Command::new(totem_bin())
        .args([
            "--url",
            &base_url,
            "--token",
            &root_tok,
            "dev",
            "approve",
            &ask.approval_id.to_string(),
            "--correlation-id",
            &ask.correlation_id.to_string(),
            "--payload-hash",
            &ask.payload_hash,
            "--expires-at",
            &ask.expires_at.to_rfc3339(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    cancelled_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"n\n")
        .await
        .unwrap();
    let cancelled_out = cancelled_child.wait_with_output().await.unwrap();
    assert!(!cancelled_out.status.success());
    let cancelled_err = String::from_utf8_lossy(&cancelled_out.stderr);
    assert!(cancelled_err.contains(&ask.approval_id.to_string()));
    assert!(cancelled_err.contains(&ask.correlation_id.to_string()));
    assert!(cancelled_err.contains(&ask.payload_hash));
    assert!(cancelled_err.contains("Cancelled"));

    // 2. Wrong payload hash with `--yes` fails cleanly with HTTP 400.
    let bad = Command::new(totem_bin())
        .args([
            "--url",
            &base_url,
            "--token",
            &root_tok,
            "dev",
            "approve",
            &ask.approval_id.to_string(),
            "--correlation-id",
            &ask.correlation_id.to_string(),
            "--payload-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--expires-at",
            &ask.expires_at.to_rfc3339(),
            "--yes",
        ])
        .output()
        .await
        .unwrap();
    assert!(!bad.status.success());
    assert_eq!(bad.status.code(), Some(1));
    let bad_text = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_text.contains("does not match"), "{bad_text}");

    // 3. Valid `totem approve --yes` succeeds and unblocks the suspended request!
    let ok = Command::new(totem_bin())
        .args([
            "--url",
            &base_url,
            "--token",
            &root_tok,
            "--json",
            "dev",
            "approve",
            &ask.approval_id.to_string(),
            "--correlation-id",
            &ask.correlation_id.to_string(),
            "--payload-hash",
            &ask.payload_hash,
            "--expires-at",
            &ask.expires_at.to_rfc3339(),
            "--reason",
            "verified by human",
            "--yes",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let decision: ApprovalDecisionResponse = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(decision.approval_id, ask.approval_id);
    assert!(decision.approved);

    let req_out = req_task.await.unwrap();
    assert!(
        req_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&req_out.stderr)
    );
    let rr: RequestResponse = serde_json::from_slice(&req_out.stdout).unwrap();
    assert!(matches!(rr.outcome.kind, EventKind::Response { .. }));
    assert_eq!(rr.outcome.payload["executed"], true);

    supervisor.shutdown_all();
}
