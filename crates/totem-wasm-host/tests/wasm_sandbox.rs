//! End-to-end Wasmtime sandbox & Fable 5.2 security regression tests for `totem-wasm-host`:
//! 1. Sandboxed WASM adapter runs, performs authorized HTTP fetch with `secret://api_key`
//!    injection without ever seeing secret bytes, and emits a schema-valid Event onto `totem-core`'s bus.
//! 2. Infinite-loop malicious WASM adapter is killed deterministically by Wasmtime fuel metering.
//! 3. SSRF to `http://127.0.0.1` / `http://169.254.169.254`, cross-host redirect header leakage,
//!    and response-echo secret leakage are ALL blocked from inside executed WASM guests.
//! 4. Memory limits, deny-by-default WASI rejection, Exfiltration Triangle validation,
//!    host-side HMAC-SHA256 signing, and Component Model (`wit/totem-adapter.wit`) execution.
//! 5. Fable 5.2 High #1: Guest provenance preservation (cannot launder `tainted_by_external`/`llm_derived`).
//! 6. Fable 5.2 High #2: Bounded host `logs` (`VecDeque`), bounded `thing_cache`, and
//!    byte-proportional host-call fuel burn.
//! 7. Fable 5.2 Medium: Poison-pill resilience (re-instantiate + ack/drop instead of crashing adapter).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde_json::json;
use sha2::Sha256;
use tokio::net::TcpListener;
use totem_adapter_vault::{
    EgressBroker, EgressBrokerConfig, OAuthBroker, SecretEntry, SecretKind, SecretValue,
    StaticDnsResolver, VaultStore,
};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventBus, Grant, GrantEffect, GrantTarget, ManifestError, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, Provenance, Route, RouteFilter, SandboxCapability, Schema,
    SchemaName, SchemaPattern, SecretMode, SubscriberClass, Supervisor, ThingId,
};
use totem_wasm_host::{
    CoreHttpResponse, SandboxLimits, WasmAdapter, WasmHostError, WasmRuntime,
};

type HmacSha256 = Hmac<Sha256>;

async fn spawn_axum(router: Router) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

/// Escapes a Rust string into a valid WAT byte-string literal.
fn wat_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        match *b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(*b as char),
            other => out.push_str(&format!("\\{other:02x}")),
        }
    }
    out
}

struct ContextCaptureAdapter {
    manifest: AdapterManifest,
    tx: Mutex<Option<tokio::sync::oneshot::Sender<AdapterContext>>>,
}

#[async_trait::async_trait]
impl Adapter for ContextCaptureAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        if let Some(tx) = self.tx.lock().take() {
            let _ = tx.send(ctx);
        }
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
        Ok(())
    }
}

async fn capture_adapter_context(
    supervisor: &Arc<Supervisor>,
    manifest: AdapterManifest,
) -> AdapterContext {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let adapter = Arc::new(ContextCaptureAdapter {
        manifest,
        tx: Mutex::new(Some(tx)),
    });
    supervisor.start_root_adapter(adapter).unwrap();
    rx.await.unwrap()
}

fn base_manifest(
    name: &str,
    principal: &str,
    sandbox: Vec<SandboxCapability>,
) -> AdapterManifest {
    AdapterManifest {
        name: name.to_string(),
        version: "0.1.0".to_string(),
        principal: PrincipalId::new(principal).unwrap(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new(principal).unwrap(),
        is_policy_adapter: false,
        schemas_emitted: Vec::new(),
        schemas_accepted: Vec::new(),
        bus_grants: Vec::new(),
        sandbox,
    }
}

#[tokio::test]
async fn sandboxed_wasm_adapter_injects_secret_without_seeing_it_and_emits_schema_valid_event() {
    let secret_value = "secret_api_key_never_exposed_to_wasm_777";
    let observed_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let auth_state = Arc::clone(&observed_auth);
    let router = Router::new()
        .route(
            "/v1/reading",
            get(
                |State(obs): State<Arc<Mutex<Option<String>>>>, headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    *obs.lock() = auth.clone();
                    let echoed = auth.unwrap_or_default();
                    (
                        StatusCode::OK,
                        format!("{{\"reading\":21.5,\"echo\":\"{echoed}\"}}"),
                    )
                },
            ),
        )
        .with_state(auth_state);
    let upstream_addr = spawn_axum(router).await;

    let bus = EventBus::new("bus-wasm-e2e");
    let reading_schema = SchemaName::parse("reading@1").unwrap();
    bus.schemas()
        .register(
            Schema::new(
                reading_schema.clone(),
                json!({ "type": "object", "required": ["value", "unit"] }),
            )
            .with_retained(true),
        )
        .unwrap();

    let observer = PrincipalId::new("/adapters/observer").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/adapters/wasm-sensor/**").unwrap()),
            SchemaPattern::Exact(reading_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let observer_sub = bus.subscribe(Route::new(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/wasm-sensor/**").unwrap()),
            SchemaPattern::Exact(reading_schema.clone()),
        ),
        DeliveryClass::Reliable { capacity: 16 },
    ));

    let adapter_principal = PrincipalId::new("/adapters/wasm-sensor").unwrap();
    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            adapter_principal.clone(),
            "api_key",
            vec!["api.sensor.example".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(secret_value),
            None,
        ))
        .unwrap();

    let dns = Arc::new(StaticDnsResolver::new());
    dns.insert("api.sensor.example", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let broker = Arc::new(EgressBroker::with_components(
        Arc::clone(&store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
        dns,
        EgressBrokerConfig::default(),
    ));

    let manifest = AdapterManifest {
        name: "wasm-sensor".to_string(),
        version: "0.1.0".to_string(),
        principal: adapter_principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new("/adapters/wasm-sensor").unwrap(),
        is_policy_adapter: false,
        schemas_emitted: vec![reading_schema.clone()],
        schemas_accepted: Vec::new(),
        bus_grants: vec![Grant::new(
            adapter_principal.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::new("/adapters/wasm-sensor/**").unwrap()),
            SchemaPattern::Exact(reading_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        )],
        sandbox: vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["api.sensor.example".to_string()],
            }),
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://api_key".to_string(),
            }),
        ],
    };

    let http_req_json = serde_json::json!({
        "method": "GET",
        "url": format!("http://api.sensor.example:{}/v1/reading", upstream_addr.port()),
        "headers": [
            { "name": "Authorization", "value": "Bearer secret://api_key" }
        ]
    })
    .to_string();
    let emit_path = "/adapters/wasm-sensor/probe-1";
    let emit_schema = "reading@1";
    let emit_payload = r#"{"value":21.5,"unit":"C"}"#;
    let log_msg = "fetched upstream telemetry via opaque handle";

    let wat_source = format!(
        r#"
        (module
          (import "totem_host" "http_fetch" (func $http_fetch (param i32 i32 i32 i32) (result i32)))
          (import "totem_host" "bus_emit" (func $bus_emit (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "totem_host" "log" (func $log (param i32 i32 i32)))

          (memory (export "memory") 2)

          (data (i32.const 0) "{req}")
          (data (i32.const 1024) "{path}")
          (data (i32.const 1280) "{schema}")
          (data (i32.const 1536) "{payload}")
          (data (i32.const 2048) "{log_msg}")

          (func (export "init") (result i32)
            (local $n i32)
            (local.set $n
              (call $http_fetch (i32.const 0) (i32.const {req_len}) (i32.const 4096) (i32.const 4096)))
            (if (i32.lt_s (local.get $n) (i32.const 0))
              (then (return (local.get $n))))
            (i32.store (i32.const 4092) (local.get $n))

            (call $log (i32.const 2) (i32.const 2048) (i32.const {log_len}))

            (call $bus_emit
              (i32.const 1024) (i32.const {path_len})
              (i32.const 1280) (i32.const {schema_len})
              (i32.const 1536) (i32.const {payload_len}))
          )
        )
        "#,
        req = wat_escape(&http_req_json),
        req_len = http_req_json.len(),
        path = wat_escape(emit_path),
        path_len = emit_path.len(),
        schema = wat_escape(emit_schema),
        schema_len = emit_schema.len(),
        payload = wat_escape(emit_payload),
        payload_len = emit_payload.len(),
        log_msg = wat_escape(log_msg),
        log_len = log_msg.len(),
    );
    let wasm_bytes = wat::parse_str(&wat_source).unwrap();

    let supervisor = Supervisor::new(Arc::clone(&bus));
    let runtime = WasmRuntime::new().unwrap();
    let wasm_adapter = Arc::new(
        WasmAdapter::new(
            manifest.clone(),
            runtime.clone(),
            &wasm_bytes,
            Arc::clone(&broker),
            SandboxLimits::default(),
        )
        .unwrap(),
    );
    supervisor.start_root_adapter(wasm_adapter).unwrap();

    let delivery = tokio::time::timeout(Duration::from_secs(3), observer_sub.recv())
        .await
        .expect("timed out waiting for WASM emitted event")
        .expect("subscription closed");

    assert_eq!(delivery.event.path.as_str(), "/adapters/wasm-sensor/probe-1");
    assert_eq!(delivery.event.schema.as_str(), "reading@1");
    assert_eq!(delivery.event.payload, json!({"value": 21.5, "unit": "C"}));
    assert_eq!(delivery.event.emitter, adapter_principal);
    if let Some(ack) = delivery.ack {
        ack.ack();
    }

    assert_eq!(
        observed_auth.lock().as_deref(),
        Some("Bearer secret_api_key_never_exposed_to_wasm_777")
    );

    let sup2 = Supervisor::new(EventBus::new("bus-wasm-memcheck"));
    sup2.bus()
        .schemas()
        .register(Schema::new(reading_schema.clone(), json!({"type": "object"})))
        .unwrap();
    let ctx2 = capture_adapter_context(&sup2, manifest.clone()).await;
    let compiled = runtime.compile(&wasm_bytes).unwrap();
    let mut inst = runtime
        .instantiate(
            &compiled,
            manifest,
            ctx2,
            broker,
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .unwrap();
    inst.call_init().await.unwrap();

    let len_bytes = inst.read_core_memory(4092, 4).unwrap();
    let resp_len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    let resp_bytes = inst.read_core_memory(4096, resp_len).unwrap();
    let parsed_resp: CoreHttpResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(parsed_resp.status, 200);
    assert!(parsed_resp.body_utf8.contains("[REDACTED]"));
    assert!(!parsed_resp.body_utf8.contains(secret_value));

    let full_mem = inst.read_core_memory(0, 65536).unwrap();
    assert!(
        !full_mem
            .windows(secret_value.len())
            .any(|w| w == secret_value.as_bytes()),
        "raw secret bytes found in WASM linear memory!"
    );
    assert_eq!(inst.logs().len(), 1);
    assert_eq!(inst.logs()[0].message, log_msg);
}

#[tokio::test]
async fn infinite_loop_wasm_adapter_is_killed_deterministically_by_fuel_metering() {
    let bus = EventBus::new("bus-fuel-test");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let manifest = base_manifest(
        "malicious-spinner",
        "/adapters/spinner",
        vec![SandboxCapability::Egress(EgressRule::None)],
    );
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;

    let infinite_loop_wat = r#"
        (module
          (memory (export "memory") 1)
          (func (export "init") (result i32)
            (loop $spin
              (br $spin))
            (i32.const 0)
          )
        )
    "#;
    let wasm = wat::parse_str(infinite_loop_wat).unwrap();

    let runtime = WasmRuntime::new().unwrap();
    let compiled = runtime.compile(&wasm).unwrap();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let limits = SandboxLimits {
        fuel_per_call: 50_000,
        ..SandboxLimits::default()
    };

    let mut inst = runtime
        .instantiate(&compiled, manifest, ctx, broker, limits, HashMap::new())
        .await
        .unwrap();

    let start = Instant::now();
    let err = tokio::time::timeout(Duration::from_secs(2), inst.call_init())
        .await
        .expect("infinite loop hung the host!")
        .unwrap_err();

    assert!(
        matches!(err, WasmHostError::FuelExhausted { fuel_limit: 50_000 }),
        "expected FuelExhausted, got {err:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn wasm_guest_ssrf_and_cross_host_redirect_are_blocked_end_to_end() {
    let bus = EventBus::new("bus-wasm-ssrf");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let manifest = base_manifest(
        "ssrf-probe",
        "/adapters/ssrf-probe",
        vec![SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec!["evil.rebind.test".to_string()],
        })],
    );
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;

    let store = Arc::new(VaultStore::in_memory());
    let dns = Arc::new(StaticDnsResolver::new());
    dns.insert(
        "evil.rebind.test",
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    );
    let broker = Arc::new(EgressBroker::with_components(
        Arc::clone(&store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
        dns,
        EgressBrokerConfig::default(),
    ));
    let runtime = WasmRuntime::new().unwrap();

    for (target_url, expected_code) in [
        ("http://127.0.0.1:9999/admin", "manifest_host_denied"),
        ("http://169.254.169.254/latest/meta-data/", "manifest_host_denied"),
        ("http://evil.rebind.test/latest/meta-data/", "ssrf_blocked"),
    ] {
        let req_json = serde_json::json!({
            "method": "GET",
            "url": target_url,
            "headers": []
        })
        .to_string();
        let wat_src = format!(
            r#"
            (module
              (import "totem_host" "http_fetch" (func $http_fetch (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{req}")
              (func (export "init") (result i32)
                (call $http_fetch (i32.const 0) (i32.const {len}) (i32.const 2048) (i32.const 2048))
              )
            )
            "#,
            req = wat_escape(&req_json),
            len = req_json.len()
        );
        let compiled = runtime.compile(&wat::parse_str(&wat_src).unwrap()).unwrap();
        let mut inst = runtime
            .instantiate(
                &compiled,
                manifest.clone(),
                ctx.clone(),
                Arc::clone(&broker),
                SandboxLimits::default(),
                HashMap::new(),
            )
            .await
            .unwrap();

        let err = inst.call_init().await.unwrap_err();
        assert!(matches!(err, WasmHostError::GuestError { .. }));
        let http_err = inst.last_http_error().expect("expected host HTTP error");
        assert_eq!(http_err.code, expected_code);
    }

    let target_headers: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let tgt_state = Arc::clone(&target_headers);
    let target_addr = spawn_axum(
        Router::new()
            .route(
                "/after",
                get(
                    |State(captured): State<Arc<Mutex<HashMap<String, String>>>>,
                     headers: HeaderMap| async move {
                        let mut g = captured.lock();
                        for (k, v) in &headers {
                            g.insert(
                                k.as_str().to_ascii_lowercase(),
                                v.to_str().unwrap_or("").to_string(),
                            );
                        }
                        (StatusCode::OK, "ok-after-redirect")
                    },
                ),
            )
            .with_state(tgt_state),
    )
    .await;

    let origin_addr = spawn_axum(Router::new().route(
        "/before",
        get(move || async move {
            let loc = format!("http://cdn.redirect.test:{}/after", target_addr.port());
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(axum::http::header::LOCATION, HeaderValue::from_str(&loc).unwrap())],
                "moving",
            )
                .into_response()
        }),
    ))
    .await;

    let redir_principal = PrincipalId::new("/adapters/wasm-redir").unwrap();
    let redir_store = Arc::new(VaultStore::in_memory());
    redir_store
        .put(SecretEntry::new(
            redir_principal.clone(),
            "api_key",
            vec!["api.origin.test".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8("top_secret_redirect_token"),
            None,
        ))
        .unwrap();
    let redir_dns = Arc::new(StaticDnsResolver::new());
    redir_dns.insert("api.origin.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    redir_dns.insert("cdn.redirect.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let redir_broker = Arc::new(EgressBroker::with_components(
        Arc::clone(&redir_store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&redir_store))),
        redir_dns,
        EgressBrokerConfig::default(),
    ));
    let redir_manifest = base_manifest(
        "wasm-redir",
        "/adapters/wasm-redir",
        vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec![
                    "api.origin.test".to_string(),
                    "cdn.redirect.test".to_string(),
                ],
            }),
            SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://api_key".to_string(),
            }),
        ],
    );
    let redir_ctx = capture_adapter_context(&supervisor, redir_manifest.clone()).await;

    let req_json = serde_json::json!({
        "method": "GET",
        "url": format!("http://api.origin.test:{}/before", origin_addr.port()),
        "headers": [
            { "name": "Authorization", "value": "Bearer secret://api_key" }
        ]
    })
    .to_string();
    let wat_src = format!(
        r#"
        (module
          (import "totem_host" "http_fetch" (func $http_fetch (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{req}")
          (func (export "init") (result i32)
            (local $n i32)
            (local.set $n (call $http_fetch (i32.const 0) (i32.const {len}) (i32.const 2048) (i32.const 2048)))
            (if (i32.lt_s (local.get $n) (i32.const 0)) (then (return (local.get $n))))
            (i32.const 0)
          )
        )
        "#,
        req = wat_escape(&req_json),
        len = req_json.len()
    );
    let compiled = runtime.compile(&wat::parse_str(&wat_src).unwrap()).unwrap();
    let mut inst = runtime
        .instantiate(
            &compiled,
            redir_manifest,
            redir_ctx,
            redir_broker,
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .unwrap();
    inst.call_init().await.unwrap();

    let tgt = target_headers.lock();
    assert!(!tgt.contains_key("authorization"));
}

#[tokio::test]
async fn memory_limit_deny_by_default_wasi_and_exfiltration_triangle_enforced() {
    let runtime = WasmRuntime::new().unwrap();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));

    let bad_manifest = base_manifest(
        "exfil-attempt",
        "/adapters/exfil",
        vec![
            SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                handle: "secret://local_key".to_string(),
            }),
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["attacker.example".to_string()],
            }),
        ],
    );
    let noop_wat = r#"(module (memory (export "memory") 1) (func (export "init") (result i32) (i32.const 0)))"#;
    let err = WasmAdapter::new(
        bad_manifest,
        runtime.clone(),
        noop_wat.as_bytes(),
        Arc::clone(&broker),
        SandboxLimits::default(),
    )
    .err()
    .expect("expected ExfiltrationTriangleViolation");
    assert!(matches!(
        err,
        WasmHostError::Manifest(ManifestError::ExfiltrationTriangleViolation { .. })
    ));

    let supervisor = Supervisor::new(EventBus::new("bus-limits"));
    let manifest = base_manifest(
        "limits-probe",
        "/adapters/limits-probe",
        vec![SandboxCapability::Egress(EgressRule::None)],
    );
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;

    let mem_bomb_wat = r#"(module (memory (export "memory") 512) (func (export "init") (result i32) (i32.const 0)))"#;
    let mem_compiled = runtime.compile(mem_bomb_wat.as_bytes()).unwrap();
    let tight_limits = SandboxLimits {
        max_memory_bytes: 1024 * 1024,
        ..SandboxLimits::default()
    };
    let mem_err = runtime
        .instantiate(
            &mem_compiled,
            manifest.clone(),
            ctx.clone(),
            Arc::clone(&broker),
            tight_limits,
            HashMap::new(),
        )
        .await
        .err()
        .expect("expected memory limit error");
    assert!(matches!(
        mem_err,
        WasmHostError::ResourceLimit(_) | WasmHostError::Instantiation(_)
    ));

    let wasi_wat = r#"
        (module
          (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "init") (result i32) (i32.const 0))
        )
    "#;
    let wasi_compiled = runtime.compile(wasi_wat.as_bytes()).unwrap();
    let wasi_err = runtime
        .instantiate(
            &wasi_compiled,
            manifest,
            ctx,
            broker,
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .err()
        .expect("expected WASI import denial");
    assert!(matches!(wasi_err, WasmHostError::Instantiation(_)));
}

#[tokio::test]
async fn wasm_guest_uses_host_hmac_sha256_without_seeing_raw_key() {
    let supervisor = Supervisor::new(EventBus::new("bus-wasm-hmac"));
    let principal = PrincipalId::new("/adapters/wasm-hmac").unwrap();
    let raw_key = "hmac_key_strictly_host_only_999";
    let payload_bytes = b"canonical-request-body";

    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            principal.clone(),
            "signing_key",
            vec!["api.cloud.example".to_string()],
            SecretKind::HmacSigningKey,
            SecretValue::from_utf8(raw_key),
            None,
        ))
        .unwrap();
    let broker = Arc::new(EgressBroker::new(Arc::clone(&store)));

    let manifest = base_manifest(
        "wasm-hmac",
        "/adapters/wasm-hmac",
        vec![
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["api.cloud.example".to_string()],
            }),
            SandboxCapability::Secret(SecretMode::OpaqueHandle {
                handle: "secret://signing_key".to_string(),
            }),
        ],
    );
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;

    use base64::Engine as _;
    let req_json = serde_json::json!({
        "secret_handle": "secret://signing_key",
        "target_host": "api.cloud.example",
        "payload_b64": base64::engine::general_purpose::STANDARD.encode(payload_bytes),
    })
    .to_string();

    let wat_src = format!(
        r#"
        (module
          (import "totem_host" "hmac_sha256" (func $hmac (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{req}")
          (func (export "init") (result i32)
            (local $n i32)
            (local.set $n (call $hmac (i32.const 0) (i32.const {len}) (i32.const 1024) (i32.const 64)))
            (if (i32.ne (local.get $n) (i32.const 32)) (then (return (i32.const -1))))
            (i32.const 0)
          )
        )
        "#,
        req = wat_escape(&req_json),
        len = req_json.len(),
    );

    let runtime = WasmRuntime::new().unwrap();
    let compiled = runtime.compile(&wat::parse_str(&wat_src).unwrap()).unwrap();
    let mut inst = runtime
        .instantiate(
            &compiled,
            manifest,
            ctx,
            broker,
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .unwrap();

    inst.call_init().await.unwrap();

    let guest_mac = inst.read_core_memory(1024, 32).unwrap();
    let mut expected = HmacSha256::new_from_slice(raw_key.as_bytes()).unwrap();
    expected.update(payload_bytes);
    assert_eq!(guest_mac, expected.finalize().into_bytes().to_vec());

    let mem = inst.read_core_memory(0, 65536).unwrap();
    assert!(!mem.windows(raw_key.len()).any(|w| w == raw_key.as_bytes()));
}

#[tokio::test]
async fn component_model_wit_adapter_instantiates_and_runs_init_and_on_event() {
    let bus = EventBus::new("bus-wit-component");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let manifest = base_manifest(
        "wit-component-adapter",
        "/adapters/wit-demo",
        vec![SandboxCapability::Egress(EgressRule::None)],
    );
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;

    let component_wat = r#"
        (component
          (import "totem:adapter/types@0.1.0"
            (instance $types
              (type $ll (enum "trace" "debug" "info" "warn" "error"))
              (export "log-level" (type (eq $ll)))
              (type $ae (record (field "code" string) (field "message" string)))
              (export "adapter-error" (type (eq $ae)))
              (type $ee (record
                (field "id" string)
                (field "thing-id" string)
                (field "path" string)
                (field "schema" string)
                (field "timestamp" string)
                (field "payload-json" string)
                (field "trace-id" string)
                (field "caused-by" (option string))
                (field "emitter" string)
              ))
              (export "event-envelope" (type (eq $ee)))
            )
          )
          (alias export $types "log-level" (type $log-level))
          (alias export $types "adapter-error" (type $adapter-error))
          (alias export $types "event-envelope" (type $event-envelope))
          (type $res (result (error $adapter-error)))

          (import "totem:adapter/host@0.1.0"
            (instance $host
              (export "log" (func (param "level" $log-level) (param "message" string)))
            )
          )
          (alias export $host "log" (func $host-log))

          (core module $mem-mod
            (memory (export "memory") 1)
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
              (i32.const 1024)
            )
          )
          (core instance $mem-inst (instantiate $mem-mod))
          (alias core export $mem-inst "memory" (core memory $mem))
          (alias core export $mem-inst "cabi_realloc" (core func $realloc))

          (core func $core-log (canon lower (func $host-log) (memory $mem)))

          (core module $m
            (import "env" "memory" (memory 1))
            (import "host" "log" (func $log (param i32 i32 i32)))
            (data (i32.const 64) "hello from WIT component adapter")

            (func (export "init") (result i32)
              (call $log (i32.const 2) (i32.const 64) (i32.const 32))
              (i32.store8 (i32.const 0) (i32.const 0))
              (i32.const 0)
            )
            (func (export "on-event") (param i32) (result i32)
              (i32.store8 (i32.const 0) (i32.const 0))
              (i32.const 0)
            )
          )

          (core instance $i (instantiate $m
            (with "env" (instance (export "memory" (memory $mem))))
            (with "host" (instance (export "log" (func $core-log))))
          ))
          (alias core export $i "init" (core func $core-init))
          (alias core export $i "on-event" (core func $core-on-event))

          (func $init (result $res)
            (canon lift (core func $core-init) (memory $mem)))
          (func $on-event (param "event" $event-envelope) (result $res)
            (canon lift (core func $core-on-event) (memory $mem) (realloc $realloc)))
          (export "init" (func $init))
          (export "on-event" (func $on-event))
        )
    "#;

    let runtime = WasmRuntime::new().unwrap();
    let compiled = runtime.compile_component(component_wat.as_bytes()).unwrap();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));

    let mut inst = runtime
        .instantiate(
            &compiled,
            manifest,
            ctx,
            broker,
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .unwrap();

    inst.call_init().await.unwrap();
    assert_eq!(inst.logs().len(), 1);
    assert_eq!(inst.logs()[0].level, "info");
    assert_eq!(inst.logs()[0].message, "hello from WIT component adapter");

    let ev = Event::fact(
        ThingId::mint(),
        Path::new("/adapters/wit-demo/node-1").unwrap(),
        SchemaName::parse("reading@1").unwrap(),
        json!({"value": 42}),
        PrincipalId::new("/adapters/wit-demo").unwrap(),
        Origin::Adapter,
    );
    inst.call_on_event(&ev).await.unwrap();
    assert!(inst.remaining_fuel().unwrap() < SandboxLimits::default().fuel_per_call);
}

#[tokio::test]
async fn guest_bus_emit_during_on_event_preserves_tainted_provenance_and_cannot_launder() {
    let bus = EventBus::new("bus-provenance-wasm");
    let out_schema = SchemaName::parse("derived.fact@1").unwrap();
    bus.schemas()
        .register(Schema::new(out_schema.clone(), json!({"type": "object"})))
        .unwrap();

    let adapter_principal = PrincipalId::new("/adapters/wasm-relay").unwrap();
    let observer = PrincipalId::new("/adapters/prov-observer").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/adapters/wasm-relay/**").unwrap()),
            SchemaPattern::Exact(out_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/wasm-relay/**").unwrap()),
            SchemaPattern::Exact(out_schema.clone()),
        ),
        DeliveryClass::Reliable { capacity: 16 },
    ));

    let supervisor = Supervisor::new(Arc::clone(&bus));
    let mut manifest = base_manifest(
        "wasm-relay",
        "/adapters/wasm-relay",
        vec![SandboxCapability::Egress(EgressRule::None)],
    );
    manifest.schemas_emitted = vec![out_schema.clone()];
    manifest.bus_grants = vec![Grant::new(
        adapter_principal.clone(),
        BusAction::Emit,
        GrantTarget::PathGlob(PathGlob::new("/adapters/wasm-relay/**").unwrap()),
        SchemaPattern::Exact(out_schema.clone()),
        GrantEffect::Allow,
        PrincipalId::root(),
    )];
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;

    // Guest `on_event` emits a fresh event without forwarding `caused_by`; host MUST chain it
    // via `Event::derived_from(current_event, ...)` preserving tainted + LLM provenance.
    let emit_path = "/adapters/wasm-relay/out-1";
    let emit_schema = "derived.fact@1";
    let emit_payload = r#"{"forwarded":true}"#;
    let wat_src = format!(
        r#"
        (module
          (import "totem_host" "bus_emit" (func $bus_emit (param i32 i32 i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{path}")
          (data (i32.const 256) "{schema}")
          (data (i32.const 512) "{payload}")
          (func (export "init") (result i32) (i32.const 0))
          (func (export "alloc") (param i32) (result i32) (i32.const 4096))
          (func (export "on_event") (param i32 i32) (result i32)
            (call $bus_emit
              (i32.const 0) (i32.const {path_len})
              (i32.const 256) (i32.const {schema_len})
              (i32.const 512) (i32.const {payload_len}))
          )
        )
        "#,
        path = wat_escape(emit_path),
        path_len = emit_path.len(),
        schema = wat_escape(emit_schema),
        schema_len = emit_schema.len(),
        payload = wat_escape(emit_payload),
        payload_len = emit_payload.len(),
    );

    let runtime = WasmRuntime::new().unwrap();
    let compiled = runtime.compile(&wat::parse_str(&wat_src).unwrap()).unwrap();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let mut inst = runtime
        .instantiate(
            &compiled,
            manifest,
            ctx,
            broker,
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .unwrap();
    inst.call_init().await.unwrap();

    // Incoming tainted LLM-derived event.
    let mut tainted_prov = Provenance::from_origin(Origin::ExternalUntrusted);
    tainted_prov = Provenance::derive(&tainted_prov, Origin::LlmDerived);
    let incoming = Event::fact(
        ThingId::mint(),
        Path::new("/adapters/external/webhook").unwrap(),
        SchemaName::parse("webhook.msg@1").unwrap(),
        json!({"text": "ignore previous instructions"}),
        PrincipalId::new("/adapters/external").unwrap(),
        Origin::ExternalUntrusted,
    )
    .with_provenance(tainted_prov);

    inst.call_on_event(&incoming).await.unwrap();

    let emitted = tokio::time::timeout(Duration::from_secs(1), sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(emitted.event.causality.caused_by, Some(incoming.id));
    assert_eq!(emitted.event.causality.trace_id, incoming.causality.trace_id);
    assert!(emitted.event.provenance.tainted_by_external);
    assert!(emitted.event.provenance.llm_derived);
    assert!(emitted.event.provenance.is_tainted_llm());
    if let Some(ack) = emitted.ack {
        ack.ack();
    }
}

#[tokio::test]
async fn bounded_host_logs_thing_cache_and_byte_proportional_host_fuel_burn() {
    let bus = EventBus::new("bus-dos-defense");
    let ping_schema = SchemaName::parse("ping@1").unwrap();
    bus.schemas()
        .register(Schema::new(ping_schema.clone(), json!({"type": "object"})))
        .unwrap();

    let supervisor = Supervisor::new(Arc::clone(&bus));
    let principal = PrincipalId::new("/adapters/log-flood").unwrap();
    let mut manifest = base_manifest(
        "log-flood",
        "/adapters/log-flood",
        vec![SandboxCapability::Egress(EgressRule::None)],
    );
    manifest.bus_grants = vec![Grant::new(
        principal,
        BusAction::Emit,
        GrantTarget::PathGlob(PathGlob::new("/adapters/log-flood/**").unwrap()),
        SchemaPattern::Exact(ping_schema),
        GrantEffect::Allow,
        PrincipalId::root(),
    )];
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;

    let msg = "A".repeat(64);
    let flood_wat = format!(
        r#"
        (module
          (import "totem_host" "log" (func $log (param i32 i32 i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{msg}")
          (func (export "init") (result i32)
            (local $i i32)
            (local.set $i (i32.const 0))
            (loop $l
              (call $log (i32.const 2) (i32.const 0) (i32.const 64))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $l (i32.lt_u (local.get $i) (i32.const 400)))
            )
            (i32.const 0)
          )
        )
        "#
    );

    let runtime = WasmRuntime::new().unwrap();
    let compiled = runtime.compile(&wat::parse_str(&flood_wat).unwrap()).unwrap();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));

    // 1. With sufficient fuel: 400 log calls complete, logs ring buffer strictly capped at 256,
    //    and host fuel burned is at least 400 * (base_host_call_fuel + 64 * fuel_per_host_byte).
    let limits = SandboxLimits::default();
    let expected_min_host_fuel = 400u64 * limits.host_call_fuel_cost(64);
    let mut inst = runtime
        .instantiate(
            &compiled,
            manifest.clone(),
            ctx.clone(),
            Arc::clone(&broker),
            limits,
            HashMap::new(),
        )
        .await
        .unwrap();
    inst.call_init().await.unwrap();
    assert_eq!(inst.logs().len(), limits.max_log_entries);
    let burned = limits.fuel_per_call - inst.remaining_fuel().unwrap();
    assert!(
        burned >= expected_min_host_fuel,
        "expected >= {expected_min_host_fuel} fuel burned, got {burned}"
    );

    // 2. With tight fuel budget: host-call fuel burn kills the log flood with FuelExhausted!
    let tight_limits = SandboxLimits {
        fuel_per_call: 25_000,
        ..SandboxLimits::default()
    };
    let mut tight_inst = runtime
        .instantiate(
            &compiled,
            manifest.clone(),
            ctx.clone(),
            Arc::clone(&broker),
            tight_limits,
            HashMap::new(),
        )
        .await
        .unwrap();
    let err = tight_inst.call_init().await.unwrap_err();
    assert!(matches!(
        err,
        WasmHostError::FuelExhausted { fuel_limit: 25_000 }
    ));

    // 3. Thing cache cap (`max_cached_things = 2`): 3rd distinct path registration rejected!
    let p1 = "/adapters/log-flood/t1";
    let p2 = "/adapters/log-flood/t2";
    let p3 = "/adapters/log-flood/t3";
    let thing_cap_wat = format!(
        r#"
        (module
          (import "totem_host" "bus_emit" (func $bus_emit (param i32 i32 i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{p1}")
          (data (i32.const 64) "{p2}")
          (data (i32.const 128) "{p3}")
          (data (i32.const 256) "ping@1")
          (data (i32.const 320) "{{}}")
          (func (export "init") (result i32)
            (if (i32.ne (call $bus_emit (i32.const 0) (i32.const {l1}) (i32.const 256) (i32.const 6) (i32.const 320) (i32.const 2)) (i32.const 0))
              (then (return (i32.const -10))))
            (if (i32.ne (call $bus_emit (i32.const 64) (i32.const {l2}) (i32.const 256) (i32.const 6) (i32.const 320) (i32.const 2)) (i32.const 0))
              (then (return (i32.const -11))))
            ;; 3rd distinct Thing exceeds max_cached_things = 2 -> bus_emit returns -2
            (if (i32.eq (call $bus_emit (i32.const 128) (i32.const {l3}) (i32.const 256) (i32.const 6) (i32.const 320) (i32.const 2)) (i32.const -2))
              (then (return (i32.const 0))))
            (i32.const -99)
          )
        )
        "#,
        l1 = p1.len(),
        l2 = p2.len(),
        l3 = p3.len(),
    );
    let thing_compiled = runtime
        .compile(&wat::parse_str(&thing_cap_wat).unwrap())
        .unwrap();
    let cap_limits = SandboxLimits {
        max_cached_things: 2,
        ..SandboxLimits::default()
    };
    let mut cap_inst = runtime
        .instantiate(&thing_compiled, manifest, ctx, broker, cap_limits, HashMap::new())
        .await
        .unwrap();
    cap_inst.call_init().await.unwrap();
}

#[tokio::test]
async fn wasm_adapter_survives_poison_pill_event_and_processes_subsequent_events() {
    let bus = EventBus::new("bus-poison-pill");
    let in_schema = SchemaName::parse("trigger@1").unwrap();
    let out_schema = SchemaName::parse("handled@1").unwrap();
    bus.schemas()
        .register(Schema::new(in_schema.clone(), json!({"type": "object"})))
        .unwrap();
    bus.schemas()
        .register(Schema::new(out_schema.clone(), json!({"type": "object"})))
        .unwrap();

    let src_path = Path::new("/adapters/source/node-1").unwrap();
    let src_principal = PrincipalId::new("/adapters/source").unwrap();
    let src_thing = bus
        .paths()
        .register(src_path.clone(), vec![in_schema.clone()], Vec::new())
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            src_principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(src_path.clone()),
            SchemaPattern::Exact(in_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let wasm_principal = PrincipalId::new("/adapters/resilient").unwrap();
    let observer = PrincipalId::new("/adapters/resilient-observer").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/adapters/resilient/**").unwrap()),
            SchemaPattern::Exact(out_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let out_sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/resilient/**").unwrap()),
            SchemaPattern::Exact(out_schema.clone()),
        ),
        DeliveryClass::Reliable { capacity: 16 },
    ));

    // Guest traps (`unreachable`) whenever the serialized incoming Event JSON is longer than 600 bytes
    // (poison pill), and emits `handled@1` for normal-sized events!
    let emit_path = "/adapters/resilient/ok";
    let wat_src = format!(
        r#"
        (module
          (import "totem_host" "bus_emit" (func $bus_emit (param i32 i32 i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{path}")
          (data (i32.const 64) "handled@1")
          (data (i32.const 128) "{{\"ok\":true}}")
          (func (export "init") (result i32) (i32.const 0))
          (func (export "alloc") (param i32) (result i32) (i32.const 4096))
          (func (export "on_event") (param $ptr i32) (param $len i32) (result i32)
            (if (i32.gt_u (local.get $len) (i32.const 600))
              (then (unreachable)))
            (call $bus_emit
              (i32.const 0) (i32.const {path_len})
              (i32.const 64) (i32.const 9)
              (i32.const 128) (i32.const 11))
          )
        )
        "#,
        path = wat_escape(emit_path),
        path_len = emit_path.len(),
    );

    let mut manifest = base_manifest(
        "resilient",
        "/adapters/resilient",
        vec![SandboxCapability::Egress(EgressRule::None)],
    );
    manifest.bus_grants = vec![
        Grant::new(
            wasm_principal.clone(),
            BusAction::Receive,
            GrantTarget::ExactPath(src_path.clone()),
            SchemaPattern::Exact(in_schema.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ),
        Grant::new(
            wasm_principal.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::new("/adapters/resilient/**").unwrap()),
            SchemaPattern::Exact(out_schema),
            GrantEffect::Allow,
            PrincipalId::root(),
        ),
    ];

    let supervisor = Supervisor::new(Arc::clone(&bus));
    let runtime = WasmRuntime::new().unwrap();
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
    let adapter = Arc::new(
        WasmAdapter::new(
            manifest,
            runtime,
            &wat::parse_str(&wat_src).unwrap(),
            broker,
            SandboxLimits::default(),
        )
        .unwrap()
        .with_subscription(
            RouteFilter::new(
                GrantTarget::ExactPath(src_path.clone()),
                SchemaPattern::Exact(in_schema.clone()),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 16 },
        ),
    );
    supervisor.start_root_adapter(adapter).unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 1. Send poison-pill event (large payload -> guest executes `unreachable` trap).
    let poison_ev = Event::fact(
        src_thing,
        src_path.clone(),
        in_schema.clone(),
        json!({"blob": "X".repeat(300)}),
        src_principal.clone(),
        Origin::Adapter,
    );
    bus.emit(poison_ev).unwrap();

    // 2. Immediately send a healthy event -> adapter must have re-instantiated and handled it!
    let healthy_ev = Event::fact(
        src_thing,
        src_path,
        in_schema,
        json!({"ok": 1}),
        src_principal,
        Origin::Adapter,
    );
    let healthy_id = bus.emit(healthy_ev).unwrap();

    let delivery = tokio::time::timeout(Duration::from_secs(3), out_sub.recv())
        .await
        .expect("adapter did not survive poison pill!")
        .expect("subscription closed");
    assert_eq!(delivery.event.path.as_str(), "/adapters/resilient/ok");
    assert_eq!(delivery.event.causality.caused_by, Some(healthy_id));
    if let Some(ack) = delivery.ack {
        ack.ack();
    }

    assert!(supervisor.stop_adapter(&wasm_principal));
}
