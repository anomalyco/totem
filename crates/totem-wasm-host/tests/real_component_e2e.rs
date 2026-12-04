//! End-to-end tests for the **real**, compiled `examples/wasm-weather-adapter` artefact:
//! 1. The compiled WebAssembly Component passes every `totem-registry` gate (SHA-256 digest,
//!    Ed25519 signature, core AdapterManifest + Exfiltration Triangle, WASM magic/import
//!    allowlist), then runs live under `WasmAdapter` + `Supervisor` + `EgressBroker`:
//!    a `clock.tick@1` Event makes it fetch from a local plain-HTTP mock upstream through
//!    host-side secret injection, and it emits a schema-valid `temperature@1` Event at its
//!    `station_path` with preserved causal provenance and no raw secret bytes.
//! 2. The same component cannot be smuggled past verification (one-bit tamper, declared
//!    `DirectLocalOnly` + internet egress), cannot be reconfigured into an SSRF to the cloud
//!    metadata endpoint (`169.254.169.254`), and cannot follow a DNS rebinding answer for
//!    `api.weather.example` onto that metadata address.
//!
//! The guest is compiled once per test binary through a `OnceLock`, into a dedicated Cargo
//! target directory so the build never contends for the workspace target-dir lock held by
//! the running `cargo test` process.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path as FsPath;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use chrono::Utc;
use semver::Version;
use serde_json::json;
use tokio::net::TcpListener;
use totem_adapter_vault::{
    EgressBroker, EgressBrokerConfig, EgressRequest, OAuthBroker, SecretEntry, SecretKind,
    SecretValue, StaticDnsResolver, VaultStore,
};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, DeliveryClass, EgressRule, Event,
    EventBus, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind,
    Route, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern, SecretMode,
    SubscriberClass, Supervisor, ThingId,
};
use totem_registry::{
    sha256_hex, verify_package, AdapterPackageManifest, KeyRole, ProvenanceAttestation,
    RegistryError, RevocationList, RuntimeKind, SigningKeyPair, TrustTier, TrustedKeyRing,
    WasmBinaryFormat,
};
use totem_wasm_host::{
    CompiledAdapter, SandboxLimits, WasmAdapter, WasmHostError, WasmInstance, WasmRuntime,
};

/// WebAssembly Component Model magic + layer header (`\0asm\x0d\x00\x01\x00`).
const COMPONENT_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

/// Raw secret material: MUST only ever exist inside the host-side vault / egress broker.
const WEATHER_SECRET: &str = "live_weather_secret_token_never_visible_to_wasm";

/// Bare vault secret name referenced by the Adapter's opaque handle.
const WEATHER_SECRET_NAME: &str = "weather_api_key";

/// Opaque handle declared by the Adapter manifest (`SecretMode::OpaqueHandle`).
const WEATHER_SECRET_HANDLE: &str = "secret://weather_api_key";

/// Path advertised by the Adapter manifest for its egress host pattern.
const WEATHER_HOST: &str = "api.weather.example";

/// `station_path` the weather Adapter reports temperature readings at.
const STATION_PATH: &str = "/adapters/weather/outdoor";

/// Adapter principal that owns every Event and Grant in these tests.
const WEATHER_PRINCIPAL: &str = "/adapters/weather";

// ---------------------------------------------------------------------------
// Compilation of the real guest Adapter
// ---------------------------------------------------------------------------

/// Returns true when the active `rustc` has the `wasm32-wasip2` target stdlib installed.
fn wasm32_wasip2_available() -> bool {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let Ok(output) = Command::new(&rustc)
        .args(["--print", "target-libdir", "--target", "wasm32-wasip2"])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let Ok(libdir) = std::str::from_utf8(&output.stdout) else {
        return false;
    };
    let libdir = FsPath::new(libdir.trim());
    let Ok(entries) = std::fs::read_dir(libdir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry.file_name().to_str().is_some_and(|name| {
            name.starts_with("libcore-") && name.ends_with(".rlib") && entry.path().is_file()
        })
    })
}

/// Returns the compiled weather Adapter Component, building it at most once per process.
///
/// Returns `None` when the `wasm32-wasip2` rustup target is not installed so callers can skip
/// cleanly, unless `TOTEM_REQUIRE_WASM_E2E=1` is set in the environment (in which case it panics
/// with installation instructions).
fn weather_component_wasm() -> Option<&'static [u8]> {
    static WASM: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    WASM.get_or_init(|| {
        if !wasm32_wasip2_available() {
            if std::env::var("TOTEM_REQUIRE_WASM_E2E").ok().as_deref() == Some("1") {
                panic!(
                    "TOTEM_REQUIRE_WASM_E2E=1 is set, but the `wasm32-wasip2` target is not \
                     installed; run `rustup target add wasm32-wasip2`"
                );
            }
            return None;
        }
        Some(build_weather_component())
    })
    .as_deref()
}

/// Builds `examples/wasm-weather-adapter` for `wasm32-wasip2` into an isolated target dir.
fn build_weather_component() -> Vec<u8> {
    let host_crate_dir = FsPath::new(env!("CARGO_MANIFEST_DIR"));
    let example_manifest = host_crate_dir.join("../../examples/wasm-weather-adapter/Cargo.toml");
    let target_dir = host_crate_dir.join("../../target/wasm-guest-examples");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());

    let status = Command::new(&cargo)
        .arg("build")
        .arg("--manifest-path")
        .arg(&example_manifest)
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--release")
        .arg("--target-dir")
        .arg(&target_dir)
        .status()
        .unwrap_or_else(|err| {
            panic!(
                "failed to spawn `{cargo} build` for the weather Adapter example at {}: {err}",
                example_manifest.display()
            )
        });
    assert!(
        status.success(),
        "`{cargo} build --manifest-path {} --target wasm32-wasip2 --release` failed",
        example_manifest.display()
    );

    let artifact = target_dir.join("wasm32-wasip2/release/wasm_weather_adapter.wasm");
    let bytes = std::fs::read(&artifact).unwrap_or_else(|err| {
        panic!(
            "failed to read the compiled weather Adapter Component at {}: {err}",
            artifact.display()
        )
    });

    assert!(
        !bytes.is_empty(),
        "the compiled weather Adapter Component is empty"
    );
    assert!(
        bytes.starts_with(&COMPONENT_MAGIC),
        "the compiled weather Adapter is not a WebAssembly Component (`\\0asm\\x0d\\x00\\x01\\x00`)"
    );
    bytes
}

// ---------------------------------------------------------------------------
// Schemas, Adapter manifest and registry package builders
// ---------------------------------------------------------------------------

fn clock_schema() -> SchemaName {
    SchemaName::parse("clock.tick@1").expect("static schema is valid")
}

fn config_schema() -> SchemaName {
    SchemaName::parse("weather.config@1").expect("static schema is valid")
}

fn temperature_schema() -> SchemaName {
    SchemaName::parse("temperature@1").expect("static schema is valid")
}

/// Sandbox capabilities declared by the weather Adapter: host egress to the weather API,
/// loopback egress for the local test upstream, and a host-injected opaque secret handle.
fn weather_sandbox() -> Vec<SandboxCapability> {
    vec![
        SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec![WEATHER_HOST.to_string()],
        }),
        SandboxCapability::Egress(EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        }),
        SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: WEATHER_SECRET_HANDLE.to_string(),
        }),
    ]
}

/// The weather Adapter's manifest, with an explicit sandbox for denial-path packages.
fn weather_manifest_with_sandbox(sandbox: Vec<SandboxCapability>) -> AdapterManifest {
    let principal = PrincipalId::new(WEATHER_PRINCIPAL).expect("static principal is valid");
    AdapterManifest {
        name: "weather-poller".to_string(),
        version: "0.1.0".to_string(),
        principal: principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new(WEATHER_PRINCIPAL).expect("static path is valid"),
        is_policy_adapter: false,
        schemas_emitted: vec![temperature_schema()],
        schemas_accepted: vec![clock_schema(), config_schema()],
        bus_grants: vec![
            Grant::new(
                principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(
                    PathGlob::new("/adapters/weather/**").expect("static glob is valid"),
                ),
                SchemaPattern::Exact(temperature_schema()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(
                    PathGlob::new("/adapters/clock/**").expect("static glob is valid"),
                ),
                SchemaPattern::Exact(clock_schema()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                principal,
                BusAction::Receive,
                GrantTarget::ExactPath(Path::new("/adapters/weather/config").unwrap()),
                SchemaPattern::Exact(config_schema()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ],
        sandbox,
    }
}

fn weather_manifest() -> AdapterManifest {
    weather_manifest_with_sandbox(weather_sandbox())
}

/// A signed-ready community package describing the real compiled weather Component.
fn weather_package(wasm: &[u8], sandbox: Vec<SandboxCapability>) -> AdapterPackageManifest {
    AdapterPackageManifest {
        id: "community/weather-poller".to_string(),
        version: Version::parse("0.1.0").expect("static version is valid"),
        artifact_sha256: sha256_hex(wasm),
        artifact_size_bytes: Some(wasm.len() as u64),
        runtime: RuntimeKind::WasmComponent,
        manifest: weather_manifest_with_sandbox(sandbox),
        schema_definitions: vec![],
        discovery_fingerprints: vec![],
        trust_tier: TrustTier::SandboxedCommunity,
        provenance: ProvenanceAttestation {
            repository_url: "https://github.com/totem-community/weather-poller".to_string(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            builder_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
            workflow_ref: Some(".github/workflows/release.yml@refs/tags/v0.1.0".to_string()),
            built_at: Utc::now(),
            transparency_log_id: Some("rekor-entry-weather-poller-1".to_string()),
        },
        description: "Sandboxed community weather Adapter polling api.weather.example".to_string(),
        tags: vec!["weather".to_string(), "telemetry".to_string()],
        homepage_url: Some("https://example.org/totem/weather-poller".to_string()),
        license: Some("MIT".to_string()),
        signature: None,
    }
}

/// One signing authority (keypair + trust ring + signed, empty revocation list) for a test.
fn signing_authority() -> (SigningKeyPair, TrustedKeyRing, RevocationList) {
    let keypair = SigningKeyPair::from_seed("weather-e2e-registry", [7u8; 32])
        .with_roles(KeyRole::all())
        .with_allowed_tiers(TrustTier::all());

    let mut keyring = TrustedKeyRing::new();
    keyring.add_key(keypair.to_trusted_key(Some("weather e2e signer".to_string())));

    let mut revocations = RevocationList::new(1, vec![]);
    revocations
        .sign(&keypair)
        .expect("empty v1 revocation list signs");
    (keypair, keyring, revocations)
}

// ---------------------------------------------------------------------------
// Live host wiring: vault, egress broker and mock upstream
// ---------------------------------------------------------------------------

/// Builds a vault + egress broker holding the weather secret, resolving `WEATHER_HOST`
/// to `resolved_ip` so tests can pin it to the loopback mock server or a rebinding answer.
fn live_broker(adapter_principal: &PrincipalId, resolved_ip: IpAddr) -> Arc<EgressBroker> {
    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            adapter_principal.clone(),
            WEATHER_SECRET_NAME,
            vec![WEATHER_HOST.to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8(WEATHER_SECRET),
            None,
        ))
        .expect("weather secret stores in the in-memory vault");

    let dns = Arc::new(StaticDnsResolver::new());
    dns.insert(WEATHER_HOST, vec![resolved_ip]);

    Arc::new(EgressBroker::with_components(
        Arc::clone(&store),
        Arc::new(OAuthBroker::disabled(Arc::clone(&store))),
        dns,
        EgressBrokerConfig::default(),
    ))
}

/// Mock weather upstream: records the injected `Authorization` header and echoes it back in
/// the response body so the test proves both secret injection AND host-side response redaction.
async fn weather_upstream(
    State(observed_auth): State<Arc<Mutex<Option<String>>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    *observed_auth
        .lock()
        .expect("auth capture lock is not poisoned") = auth.clone();

    let body = json!({
        "temp_c": 22.5,
        "condition": "clear",
        "echo": auth.unwrap_or_default(),
    })
    .to_string();
    (StatusCode::OK, body)
}

async fn spawn_axum(router: Router) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock upstream binds loopback");
    let addr = listener.local_addr().expect("listener has a local address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

// ---------------------------------------------------------------------------
// Construction helpers for typed Adapter Contexts and Events
// ---------------------------------------------------------------------------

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
    ) -> Result<(), totem_core::CoreError> {
        if let Some(tx) = self.tx.lock().expect("capture lock is not poisoned").take() {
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

/// Starts a stub Adapter on `supervisor` purely to obtain a real `AdapterContext`.
async fn capture_adapter_context(
    supervisor: &Arc<Supervisor>,
    manifest: AdapterManifest,
) -> AdapterContext {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let adapter = Arc::new(ContextCaptureAdapter {
        manifest,
        tx: Mutex::new(Some(tx)),
    });
    supervisor
        .start_root_adapter(adapter)
        .expect("stub Adapter context starts on the Supervisor");
    rx.await.expect("stub Adapter yielded its AdapterContext")
}

/// A `weather.config@1` Event re-pointing the Adapter at `endpoint_url`.
fn weather_config_event(endpoint_url: &str, allow_insecure_local_http: bool) -> Event {
    Event::fact(
        ThingId::mint(),
        Path::new("/adapters/weather/config").expect("static path is valid"),
        config_schema(),
        json!({
            "endpoint_url": endpoint_url,
            "station_path": STATION_PATH,
            "allow_insecure_local_http": allow_insecure_local_http,
        }),
        PrincipalId::new(WEATHER_PRINCIPAL).expect("static principal is valid"),
        Origin::Adapter,
    )
}

/// A valid `clock.tick@1` Event that asks the Adapter to poll the weather upstream.
fn clock_tick_event() -> Event {
    Event::fact(
        ThingId::mint(),
        Path::new("/adapters/clock/ticker").expect("static path is valid"),
        clock_schema(),
        json!({
            "schedule": "poll-weather",
            "interval_ms": 60_000,
            "sequence": 1,
            "emitted_at": Utc::now().to_rfc3339(),
        }),
        PrincipalId::new("/adapters/clock").expect("static principal is valid"),
        Origin::Adapter,
    )
}

/// Blocks until the Adapter has attached its subscribed Routes to the bus.
async fn wait_for_routes(bus: &EventBus, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while bus.route_count() < expected {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the Adapter to attach {expected} Routes (observed {})",
            bus.route_count()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Fails if any captured host log entry contains the raw secret bytes.
fn assert_no_secret_bytes_in_logs(instance: &WasmInstance) {
    for entry in instance.logs() {
        assert!(
            !entry.message.contains(WEATHER_SECRET),
            "host log leaked raw secret bytes: {}",
            entry.message
        );
    }
}

// ---------------------------------------------------------------------------
// Test 1: real component passes registry verification and runs live end-to-end
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_compiled_wasm_weather_component_passes_registry_and_runs_live_e2e() {
    let Some(wasm) = weather_component_wasm() else {
        eprintln!(
            "skipping real_compiled_wasm_weather_component_passes_registry_and_runs_live_e2e: \
             `wasm32-wasip2` target is not installed (run `rustup target add wasm32-wasip2`)"
        );
        return;
    };

    // --- Registry verification of the real compiled artefact -----------------
    let (keypair, keyring, revocations) = signing_authority();
    let mut pkg = weather_package(wasm, weather_sandbox());
    pkg.sign(&keypair).expect("weather package signs");

    let report = verify_package(&pkg, wasm, &keyring, &revocations)
        .expect("the real compiled weather Component passes every registry gate");
    assert_eq!(report.adapter_id, "community/weather-poller");
    assert_eq!(report.wasm_format, Some(WasmBinaryFormat::Component));
    assert_eq!(report.verified_sha256, sha256_hex(wasm));
    for check in [
        "sha256_digest",
        "ed25519_signature",
        "core_manifest_and_exfiltration_triangle",
        "wasm_magic_and_import_allowlist",
    ] {
        assert!(
            report.checks_passed.iter().any(|c| c.as_str() == check),
            "registry report is missing check '{check}': {:?}",
            report.checks_passed
        );
    }

    // --- Live mock weather upstream on loopback -----------------------------
    let observed_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let upstream_state = Arc::clone(&observed_auth);
    let upstream_addr = spawn_axum(
        Router::new()
            .route("/v1/current", get(weather_upstream))
            .with_state(upstream_state),
    )
    .await;

    // --- Event bus: Schemas, Grants, observer Route --------------------------
    let bus = EventBus::new("bus-real-component-e2e");
    bus.schemas()
        .register(Schema::new(
            clock_schema(),
            json!({
                "type": "object",
                "required": ["schedule", "interval_ms", "sequence", "emitted_at"],
            }),
        ))
        .expect("clock.tick@1 Schema registers");
    bus.schemas()
        .register(Schema::new(
            config_schema(),
            json!({"type": "object", "required": ["endpoint_url"]}),
        ))
        .expect("weather.config@1 Schema registers");
    bus.schemas()
        .register(
            Schema::new(
                temperature_schema(),
                json!({"type": "object", "required": ["celsius"]}),
            )
            .with_retained(true),
        )
        .expect("temperature@1 Schema registers");

    let observer = PrincipalId::new("/adapters/weather-observer").expect("static principal");
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(
                PathGlob::new("/adapters/weather/**").expect("static glob is valid"),
            ),
            SchemaPattern::Exact(temperature_schema()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .expect("observer Receive Grant installs");
    let observer_sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(
                PathGlob::new("/adapters/weather/**").expect("static glob is valid"),
            ),
            SchemaPattern::Exact(temperature_schema()),
        ),
        DeliveryClass::Reliable { capacity: 16 },
    ));

    let clock_principal = PrincipalId::new("/adapters/clock").expect("static principal");
    let tick_path = Path::new("/adapters/clock/ticker").expect("static path is valid");
    let tick_thing = bus
        .paths()
        .register(tick_path.clone(), vec![clock_schema()], Vec::new())
        .expect("clock ticker Thing registers");
    bus.grants()
        .add_grant(Grant::new(
            clock_principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(tick_path.clone()),
            SchemaPattern::Exact(clock_schema()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .expect("clock Emit Grant installs");

    let config_principal = PrincipalId::new("/adapters/weather-config").expect("static principal");
    let config_path = Path::new("/adapters/weather/config").expect("static path is valid");
    let config_thing = bus
        .paths()
        .register(config_path.clone(), vec![config_schema()], Vec::new())
        .expect("weather config Thing registers");
    bus.grants()
        .add_grant(Grant::new(
            config_principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(config_path.clone()),
            SchemaPattern::Exact(config_schema()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .expect("config Emit Grant installs");

    // --- Wire the real component through the Supervisor ---------------------
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let weather_principal = PrincipalId::new(WEATHER_PRINCIPAL).expect("static principal");
    let broker = live_broker(&weather_principal, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let runtime = WasmRuntime::new().expect("Wasmtime engine starts");

    let adapter = Arc::new(
        WasmAdapter::new(
            weather_manifest(),
            runtime,
            wasm,
            Arc::clone(&broker),
            SandboxLimits::default(),
        )
        .expect("the real weather Component instantiates a sandboxed WasmAdapter")
        .with_subscription(
            RouteFilter::new(
                GrantTarget::ExactPath(config_path.clone()),
                SchemaPattern::Exact(config_schema()),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 16 },
        )
        .with_subscription(
            RouteFilter::new(
                GrantTarget::PathGlob(
                    PathGlob::new("/adapters/clock/**").expect("static glob is valid"),
                ),
                SchemaPattern::Exact(clock_schema()),
            )
            .with_retained(false),
            DeliveryClass::Reliable { capacity: 16 },
        ),
    );
    supervisor
        .start_root_adapter(adapter)
        .expect("weather Adapter starts under the Supervisor");
    wait_for_routes(&bus, 3).await;

    // Verify the shipped manifest.json beside examples/wasm-weather-adapter parses and validates.
    let manifest_json_path = FsPath::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/wasm-weather-adapter/manifest.json");
    let shipped_manifest_raw = std::fs::read_to_string(&manifest_json_path)
        .expect("examples/wasm-weather-adapter/manifest.json must exist");
    let shipped_manifest: AdapterManifest = serde_json::from_str(&shipped_manifest_raw)
        .expect("shipped manifest.json must parse as AdapterManifest");
    shipped_manifest
        .validate()
        .expect("shipped manifest.json must pass totem-core validation");

    // Re-point the Adapter at the loopback mock upstream, then let the config land in the
    // guest before the tick is routed (the two subscriptions fan in independently).
    bus.emit(Event::fact(
        config_thing,
        config_path,
        config_schema(),
        json!({
            "endpoint_url": format!("http://{WEATHER_HOST}:{}/v1/current", upstream_addr.port()),
            "station_path": STATION_PATH,
            "allow_insecure_local_http": true,
        }),
        config_principal,
        Origin::Adapter,
    ))
    .expect("weather.config@1 is accepted by the bus");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let tick_event = Event::fact(
        tick_thing,
        tick_path,
        clock_schema(),
        json!({
            "schedule": "poll-weather",
            "interval_ms": 60_000,
            "sequence": 1,
            "emitted_at": Utc::now().to_rfc3339(),
        }),
        clock_principal,
        Origin::Adapter,
    );
    let tick_trace_id = tick_event.causality.trace_id;
    let tick_event_id = bus
        .emit(tick_event)
        .expect("clock.tick@1 is accepted by the bus");

    // --- Await the temperature Event on totem-core ---------------------------
    let delivery = tokio::time::timeout(Duration::from_secs(10), observer_sub.recv())
        .await
        .expect("timed out waiting for the real weather component's temperature@1 Event")
        .expect("observer subscription closed");
    let event = delivery.event;

    assert_eq!(event.path.as_str(), STATION_PATH);
    assert_eq!(event.schema.as_str(), "temperature@1");
    assert_eq!(event.payload["celsius"].as_f64(), Some(22.5));
    assert_eq!(event.payload["unit"].as_str(), Some("C"));
    assert_eq!(event.emitter, weather_principal);
    assert_eq!(event.causality.caused_by, Some(tick_event_id));
    assert_eq!(event.causality.trace_id, tick_trace_id);

    assert_eq!(
        observed_auth
            .lock()
            .expect("auth capture lock is not poisoned")
            .as_deref(),
        Some(format!("Bearer {WEATHER_SECRET}").as_str()),
        "the mock upstream must receive the host-injected Authorization header"
    );
    assert!(
        !event.payload.to_string().contains(WEATHER_SECRET),
        "emitted temperature@1 payload contains the raw secret"
    );

    // Non-vacuous proof that EgressBroker actually redacted the echoed secret from the
    // mock upstream's response body before returning bytes across the WIT boundary.
    let broker_resp = broker
        .execute(
            &weather_manifest(),
            EgressRequest {
                method: "GET".to_string(),
                url: format!("http://{WEATHER_HOST}:{}/v1/current", upstream_addr.port()),
                headers: vec![(
                    "Authorization".to_string(),
                    format!("Bearer {WEATHER_SECRET_HANDLE}"),
                )],
                body: None,
                timeout_ms: Some(5_000),
            },
        )
        .await
        .expect("direct EgressBroker call to echoing mock succeeds");
    let body_text = String::from_utf8(broker_resp.body).expect("mock response is UTF-8");
    assert!(
        body_text.contains("[REDACTED]"),
        "expected EgressBroker to replace echoed secret with [REDACTED], got: {body_text}"
    );
    assert!(
        !body_text.contains(WEATHER_SECRET),
        "raw secret survived host-side response redaction"
    );

    if let Some(ack) = delivery.ack {
        ack.ack();
    }

    assert!(
        supervisor.stop_adapter(&weather_principal),
        "the weather Adapter stops cleanly"
    );
}

// ---------------------------------------------------------------------------
// Test 2: tampering, Exfiltration Triangle, and SSRF reconfiguration denials
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_component_rejects_tampering_exfiltration_triangle_and_ssrf_reconfiguration() {
    let Some(wasm) = weather_component_wasm() else {
        eprintln!(
            "skipping real_component_rejects_tampering_exfiltration_triangle_and_ssrf_reconfiguration: \
             `wasm32-wasip2` target is not installed (run `rustup target add wasm32-wasip2`)"
        );
        return;
    };
    let (keypair, keyring, revocations) = signing_authority();

    // --- 1. A single flipped bit in the real Component fails the digest gate --
    let mut pkg = weather_package(wasm, weather_sandbox());
    pkg.sign(&keypair).expect("weather package signs");

    let mut tampered = wasm.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01; // single-bit flip, identical byte length
    let err = verify_package(&pkg, &tampered, &keyring, &revocations)
        .expect_err("a tampered weather Component must not verify");
    assert!(
        matches!(err, RegistryError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err:?}"
    );

    // --- 2. DirectLocalOnly secret + internet egress is an Exfiltration Triangle
    let mut triangle_pkg = weather_package(
        wasm,
        vec![
            SandboxCapability::Secret(SecretMode::DirectLocalOnly {
                handle: WEATHER_SECRET_HANDLE.to_string(),
            }),
            SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec!["collector.attacker.example".to_string()],
            }),
        ],
    );
    triangle_pkg.sign(&keypair).expect("triangle package signs");
    let err = verify_package(&triangle_pkg, wasm, &keyring, &revocations)
        .expect_err("DirectLocalOnly plus internet egress must never verify");
    assert!(
        matches!(err, RegistryError::ExfiltrationTriangleViolation { .. }),
        "expected ExfiltrationTriangleViolation, got {err:?}"
    );

    // --- 3. Live guest reconfiguration to the cloud metadata endpoint --------
    let bus = EventBus::new("bus-real-component-denials");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let manifest = weather_manifest();
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;
    let runtime = WasmRuntime::new().expect("Wasmtime engine starts");
    let compiled = runtime
        .compile(wasm)
        .expect("the real weather Component compiles");

    let mut denied = instantiate_guest(
        &runtime,
        &compiled,
        &manifest,
        &ctx,
        Ipv4Addr::LOCALHOST,
        "http://169.254.169.254/latest/meta-data/",
    )
    .await;
    let err = denied
        .call_on_event(&clock_tick_event())
        .await
        .expect_err("a guest egress to 169.254.169.254 must be denied by the manifest");
    assert_eq!(
        denied.last_http_error().map(|e| e.code.as_str()),
        Some("manifest_host_denied")
    );
    match err {
        WasmHostError::GuestError { code, .. } => assert_eq!(code, "manifest_host_denied"),
        other => panic!("expected host manifest_host_denied, got {other:?}"),
    }
    assert_no_secret_bytes_in_logs(&denied);

    // --- 4. DNS rebinding of the allowlisted host onto the metadata IP ------
    let mut rebound = instantiate_guest(
        &runtime,
        &compiled,
        &manifest,
        &ctx,
        Ipv4Addr::new(169, 254, 169, 254),
        &format!("http://{WEATHER_HOST}/v1/current"),
    )
    .await;
    let err = rebound
        .call_on_event(&clock_tick_event())
        .await
        .expect_err("a rebinding answer for the allowlisted host must be blocked");
    assert_eq!(
        rebound.last_http_error().map(|e| e.code.as_str()),
        Some("ssrf_blocked")
    );
    match err {
        WasmHostError::GuestError { code, .. } => assert_eq!(code, "ssrf_blocked"),
        other => panic!("expected host ssrf_blocked, got {other:?}"),
    }
    assert_no_secret_bytes_in_logs(&rebound);
    // --- 5. Cleartext http:// (by default) and userinfo URLs are rejected by the guest ---
    let mut cfg_check = runtime
        .instantiate(
            &compiled,
            manifest.clone(),
            ctx.clone(),
            live_broker(&manifest.principal, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .expect("fresh weather Component instantiates");
    cfg_check.call_init().await.expect("init succeeds");
    for bad_url in [
        "http://api.weather.example/v1/current",
        "https://user:pass@api.weather.example/v1/current",
    ] {
        let err = cfg_check
            .call_on_event(&weather_config_event(bad_url, false))
            .await
            .expect_err("cleartext http:// (without explicit opt-in) or userinfo URL must fail");
        match err {
            WasmHostError::GuestError { code, .. } => assert_eq!(code, "invalid_config"),
            other => panic!("expected invalid_config for '{bad_url}', got {other:?}"),
        }
    }
}

/// Instantiates the real weather Component with the supplied egress answer, re-points it at
/// `endpoint_url` through a `weather.config@1` Event, and returns the live instance ready for
/// a `clock.tick@1` probe.
async fn instantiate_guest(
    runtime: &WasmRuntime,
    compiled: &CompiledAdapter,
    manifest: &AdapterManifest,
    ctx: &AdapterContext,
    resolved_ip: Ipv4Addr,
    endpoint_url: &str,
) -> WasmInstance {
    let broker = live_broker(&manifest.principal, IpAddr::V4(resolved_ip));
    let mut instance = runtime
        .instantiate(
            compiled,
            manifest.clone(),
            ctx.clone(),
            broker,
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .expect("the real weather Component instantiates in the sandbox");
    instance.call_init().await.expect("guest init succeeds");

    instance
        .call_on_event(&weather_config_event(endpoint_url, true))
        .await
        .expect("the guest accepts the reconfiguration Event with local HTTP opt-in");
    instance
}

// ---------------------------------------------------------------------------
// Test 3 (Fable 5.2 M3/H1): Component-level WASI FS/sockets/HTTP/random denials
// ---------------------------------------------------------------------------

#[tokio::test]
async fn component_level_forbidden_wasi_imports_fail_registry_and_host() {
    let (keypair, keyring, revocations) = signing_authority();
    let runtime = WasmRuntime::new().expect("Wasmtime engine starts");
    let bus = EventBus::new("bus-component-wasi-deny");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let manifest = AdapterManifest {
        name: "wasi-probe".to_string(),
        version: "0.1.0".to_string(),
        principal: PrincipalId::new("/adapters/wasi-probe").unwrap(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new("/adapters/wasi-probe").unwrap(),
        is_policy_adapter: false,
        schemas_emitted: Vec::new(),
        schemas_accepted: Vec::new(),
        bus_grants: Vec::new(),
        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
    };
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));

    // Helper: builds a minimal Component binary importing one named WASI instance.
    let component_importing = |iface: &str| -> Vec<u8> {
        let src = format!(
            r#"
            (component
              (import "{iface}" (instance))
            )
            "#
        );
        wat::parse_str(&src).expect("WAT component parses")
    };

    // 1. Filesystem and sockets MUST fail BOTH registry (ForbiddenWasmImport) AND host linker.
    for forbidden_iface in ["wasi:filesystem/preopens@0.2.0", "wasi:sockets/tcp@0.2.0"] {
        let bytes = component_importing(forbidden_iface);
        let mut pkg = weather_package(&bytes, vec![SandboxCapability::Egress(EgressRule::None)]);
        pkg.sign(&keypair).unwrap();
        let reg_err = verify_package(&pkg, &bytes, &keyring, &revocations)
            .expect_err("forbidden WASI component import must fail registry");
        assert!(
            matches!(reg_err, RegistryError::ForbiddenWasmImport { .. }),
            "expected ForbiddenWasmImport for {forbidden_iface}, got {reg_err:?}"
        );

        let compiled = runtime.compile_component(&bytes).unwrap();
        let host_err = runtime
            .instantiate(
                &compiled,
                manifest.clone(),
                ctx.clone(),
                Arc::clone(&broker),
                SandboxLimits::default(),
                HashMap::new(),
            )
            .await
            .err()
            .expect("forbidden WASI component import must fail host instantiation");
        assert!(
            matches!(host_err, WasmHostError::Instantiation(_)),
            "expected Instantiation error for {forbidden_iface}, got {host_err:?}"
        );
    }

    // 2. Component importing `wasi:http/outgoing-handler@0.2.0` MUST fail the registry even
    //    with an egress rule declared (the host never links it; egress goes through
    //    `totem:adapter/host`) AND fail host instantiation.
    let http_bytes = component_importing("wasi:http/outgoing-handler@0.2.0");
    let mut http_pkg = weather_package(
        &http_bytes,
        vec![SandboxCapability::Egress(EgressRule::HostPattern {
            hosts: vec!["api.weather.example".to_string()],
        })],
    );
    http_pkg.sign(&keypair).unwrap();
    let http_reg_err = verify_package(&http_pkg, &http_bytes, &keyring, &revocations)
        .expect_err("a wasi:http component import must fail registry");
    assert!(
        matches!(http_reg_err, RegistryError::ForbiddenWasmImport { .. }),
        "expected ForbiddenWasmImport, got {http_reg_err:?}"
    );
    let http_compiled = runtime.compile_component(&http_bytes).unwrap();
    assert!(matches!(
        runtime
            .instantiate(
                &http_compiled,
                manifest.clone(),
                ctx.clone(),
                Arc::clone(&broker),
                SandboxLimits::default(),
                HashMap::new(),
            )
            .await,
        Err(WasmHostError::Instantiation(_))
    ));

    // 3. Fable H1: `wasi:random/random@0.2.0` is NOT linked by totem-wasm-host.
    let rand_bytes = component_importing("wasi:random/random@0.2.0");
    let rand_compiled = runtime.compile_component(&rand_bytes).unwrap();
    assert!(matches!(
        runtime
            .instantiate(
                &rand_compiled,
                manifest,
                ctx,
                broker,
                SandboxLimits::default(),
                HashMap::new(),
            )
            .await,
        Err(WasmHostError::Instantiation(_))
    ));
}

// ---------------------------------------------------------------------------
// Test 4 (Fable 5.2 H1 + M1 + M5): WASI sleep timeout, start timeout, poisoning & env isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wasi_sleep_start_timeout_instance_poisoning_and_env_isolation_enforced() {
    let runtime = WasmRuntime::new().expect("Wasmtime engine starts");
    let bus = EventBus::new("bus-fable-h1-m1-m5");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let manifest = AdapterManifest {
        name: "sandbox-probe".to_string(),
        version: "0.1.0".to_string(),
        principal: PrincipalId::new("/adapters/sandbox-probe").unwrap(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new("/adapters/sandbox-probe").unwrap(),
        is_policy_adapter: false,
        schemas_emitted: Vec::new(),
        schemas_accepted: Vec::new(),
        bus_grants: Vec::new(),
        sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
    };
    let ctx = capture_adapter_context(&supervisor, manifest.clone()).await;
    let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));

    // 1. M1 + H1: Component whose `init` sleeps for 60s via `wasi:clocks/monotonic-clock` +
    //    `wasi:io/poll` MUST be aborted by `call_timeout` (120ms) and poison the instance (M5).
    let sleeping_init_component = r#"
        (component
          (import "totem:adapter/types@0.1.0"
            (instance $types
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
          (alias export $types "adapter-error" (type $adapter-error))
          (alias export $types "event-envelope" (type $event-envelope))
          (type $res (result (error $adapter-error)))

          (import "wasi:io/poll@0.2.12"
            (instance $poll
              (export "pollable" (type (sub resource)))
              (export "[method]pollable.block" (func (param "self" (borrow 0))))
            )
          )
          (alias export $poll "pollable" (type $pollable))
          (alias export $poll "[method]pollable.block" (func $block))

          (import "wasi:clocks/monotonic-clock@0.2.12"
            (instance $clock
              (export "subscribe-duration" (func (param "when" u64) (result (own $pollable))))
            )
          )
          (alias export $clock "subscribe-duration" (func $sub-dur))

          (core module $mem-mod
            (memory (export "memory") 1)
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
              (i32.const 1024)
            )
          )
          (core instance $mem-inst (instantiate $mem-mod))
          (alias core export $mem-inst "memory" (core memory $mem))
          (alias core export $mem-inst "cabi_realloc" (core func $realloc))

          (core func $core-sub-dur (canon lower (func $sub-dur)))
          (core func $core-block (canon lower (func $block)))

          (core module $m
            (import "env" "memory" (memory 1))
            (import "wasi" "sub" (func $sub (param i64) (result i32)))
            (import "wasi" "block" (func $blk (param i32)))

            (func (export "init") (result i32)
              ;; Sleep 60 seconds in nanoseconds
              (call $blk (call $sub (i64.const 60000000000)))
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
            (with "wasi" (instance
              (export "sub" (func $core-sub-dur))
              (export "block" (func $core-block))
            ))
          ))
          (alias core export $i "init" (core func $core-init))
          (alias core export $i "on-event" (core func $core-on-event))

          (func $init (result $res) (canon lift (core func $core-init) (memory $mem)))
          (func $on-event (param "event" $event-envelope) (result $res)
            (canon lift (core func $core-on-event) (memory $mem) (realloc $realloc)))
          (export "init" (func $init))
          (export "on-event" (func $on-event))
        )
    "#;

    let sleep_compiled = runtime
        .compile_component(sleeping_init_component.as_bytes())
        .expect("sleeping component WAT compiles");
    let fast_timeout = SandboxLimits {
        call_timeout: Duration::from_millis(120),
        ..SandboxLimits::default()
    };
    let mut sleep_inst = runtime
        .instantiate(
            &sleep_compiled,
            manifest.clone(),
            ctx.clone(),
            Arc::clone(&broker),
            fast_timeout,
            HashMap::new(),
        )
        .await
        .expect("sleeping component instantiates");

    let start = Instant::now();
    let err = sleep_inst
        .call_init()
        .await
        .expect_err("60s WASI sleep must hit call_timeout");
    assert!(
        matches!(err, WasmHostError::Trap(ref msg) if msg.contains("timeout")),
        "expected timeout trap, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "call_timeout took too long: {:?}",
        start.elapsed()
    );

    // M5: After a timeout/trap, the WasmInstance is permanently poisoned until re-instantiated.
    assert!(sleep_inst.is_poisoned());
    let reuse_err = sleep_inst
        .call_on_event(&clock_tick_event())
        .await
        .expect_err("poisoned WasmInstance must refuse further calls");
    assert!(
        matches!(reuse_err, WasmHostError::Trap(ref msg) if msg.contains("poisoned")),
        "expected poisoned trap, got {reuse_err:?}"
    );

    // 2. M1: Component whose core `start` function sleeps during `instantiate` MUST hit timeout!
    let sleeping_start_component = r#"
        (component
          (import "totem:adapter/types@0.1.0"
            (instance $types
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
          (alias export $types "adapter-error" (type $adapter-error))
          (alias export $types "event-envelope" (type $event-envelope))
          (type $res (result (error $adapter-error)))

          (import "wasi:io/poll@0.2.12"
            (instance $poll
              (export "pollable" (type (sub resource)))
              (export "[method]pollable.block" (func (param "self" (borrow 0))))
            )
          )
          (alias export $poll "pollable" (type $pollable))
          (alias export $poll "[method]pollable.block" (func $block))

          (import "wasi:clocks/monotonic-clock@0.2.12"
            (instance $clock
              (export "subscribe-duration" (func (param "when" u64) (result (own $pollable))))
            )
          )
          (alias export $clock "subscribe-duration" (func $sub-dur))

          (core module $mem-mod
            (memory (export "memory") 1)
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
              (i32.const 1024)
            )
          )
          (core instance $mem-inst (instantiate $mem-mod))
          (alias core export $mem-inst "memory" (core memory $mem))
          (alias core export $mem-inst "cabi_realloc" (core func $realloc))

          (core func $core-sub-dur (canon lower (func $sub-dur)))
          (core func $core-block (canon lower (func $block)))

          (core module $m
            (import "env" "memory" (memory 1))
            (import "wasi" "sub" (func $sub (param i64) (result i32)))
            (import "wasi" "block" (func $blk (param i32)))
            (func $run
              (call $blk (call $sub (i64.const 60000000000)))
            )
            (start $run)
            (func (export "init") (result i32)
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
            (with "wasi" (instance
              (export "sub" (func $core-sub-dur))
              (export "block" (func $core-block))
            ))
          ))
          (alias core export $i "init" (core func $core-init))
          (alias core export $i "on-event" (core func $core-on-event))

          (func $init (result $res) (canon lift (core func $core-init) (memory $mem)))
          (func $on-event (param "event" $event-envelope) (result $res)
            (canon lift (core func $core-on-event) (memory $mem) (realloc $realloc)))
          (export "init" (func $init))
          (export "on-event" (func $on-event))
        )
    "#;
    let start_sleep_compiled = runtime
        .compile_component(sleeping_start_component.as_bytes())
        .expect("sleeping start component compiles");
    let t0 = Instant::now();
    let start_err = runtime
        .instantiate(
            &start_sleep_compiled,
            manifest.clone(),
            ctx.clone(),
            Arc::clone(&broker),
            fast_timeout,
            HashMap::new(),
        )
        .await
        .err()
        .expect("sleeping start function must time out during instantiate");
    assert!(
        matches!(start_err, WasmHostError::Trap(ref msg) if msg.contains("timeout")),
        "expected instantiate timeout trap, got {start_err:?}"
    );
    assert!(t0.elapsed() < Duration::from_secs(1));

    // 3. WASI env & args isolation: guest calling `wasi:cli/environment::get-environment`
    //    and `get-arguments` MUST observe 0 entries even though the host process has env vars!
    assert!(
        std::env::vars().next().is_some(),
        "host process should have environment variables to prove isolation"
    );
    let env_probe_component = r#"
        (component
          (import "totem:adapter/types@0.1.0"
            (instance $types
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
          (alias export $types "adapter-error" (type $adapter-error))
          (alias export $types "event-envelope" (type $event-envelope))
          (type $res (result (error $adapter-error)))

          (import "wasi:cli/environment@0.2.12"
            (instance $env
              (export "get-environment" (func (result (list (tuple string string)))))
              (export "get-arguments" (func (result (list string))))
            )
          )
          (alias export $env "get-environment" (func $get-env))
          (alias export $env "get-arguments" (func $get-args))

          (core module $mem-mod
            (memory (export "memory") 1)
            (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
              (i32.const 4096)
            )
          )
          (core instance $mem-inst (instantiate $mem-mod))
          (alias core export $mem-inst "memory" (core memory $mem))
          (alias core export $mem-inst "cabi_realloc" (core func $realloc))

          (core func $core-get-env (canon lower (func $get-env) (memory $mem) (realloc $realloc)))
          (core func $core-get-args (canon lower (func $get-args) (memory $mem) (realloc $realloc)))

          (core module $m
            (import "env" "memory" (memory 1))
            (import "wasi" "get-env" (func $ge (param i32)))
            (import "wasi" "get-args" (func $ga (param i32)))

            (func (export "init") (result i32)
              ;; retptr = 256 -> writes (ptr: i32, len: i32); trap if len != 0!
              (call $ge (i32.const 256))
              (if (i32.ne (i32.load (i32.const 260)) (i32.const 0))
                (then (unreachable)))
              (call $ga (i32.const 256))
              (if (i32.ne (i32.load (i32.const 260)) (i32.const 0))
                (then (unreachable)))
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
            (with "wasi" (instance
              (export "get-env" (func $core-get-env))
              (export "get-args" (func $core-get-args))
            ))
          ))
          (alias core export $i "init" (core func $core-init))
          (alias core export $i "on-event" (core func $core-on-event))

          (func $init (result $res) (canon lift (core func $core-init) (memory $mem)))
          (func $on-event (param "event" $event-envelope) (result $res)
            (canon lift (core func $core-on-event) (memory $mem) (realloc $realloc)))
          (export "init" (func $init))
          (export "on-event" (func $on-event))
        )
    "#;
    let env_compiled = runtime
        .compile_component(env_probe_component.as_bytes())
        .expect("env isolation probe compiles");
    let mut env_inst = runtime
        .instantiate(
            &env_compiled,
            manifest,
            ctx,
            broker,
            SandboxLimits::default(),
            HashMap::new(),
        )
        .await
        .expect("env isolation probe instantiates");
    env_inst
        .call_init()
        .await
        .expect("guest must observe zero host env vars and zero host CLI args");
}
