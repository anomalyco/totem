//! End-to-end tests for the hub's product routes (`/v1/hub`, `/v1/health`,
//! `/v1/integrations`, `/v1/devices`, `/v1/rooms`), the universal error envelope, and the
//! web app's static file serving.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_core::{
    BusAction, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, Schema, SchemaName, SchemaPattern, Supervisor,
};
use totem_protocol::{
    ApiErrorResponse, DeviceKind, DevicesResponse, HealthResponse, HubInfoResponse,
    IntegrationState, IntegrationsResponse, RoomsResponse,
};
use totem_server::{ServerAdapter, UiAssets};

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json<T: serde::de::DeserializeOwned>(&self) -> T {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|err| panic!("bad JSON ({err}): {}", self.text()))
    }

    fn header(&self, name: &str) -> Option<String> {
        let wanted = format!("{}:", name.to_ascii_lowercase());
        self.head.lines().find_map(|line| {
            line.to_ascii_lowercase()
                .starts_with(&wanted)
                .then(|| line[wanted.len()..].trim().to_owned())
        })
    }

    /// Asserts the universal envelope and returns its `(code, message)`.
    fn error(&self) -> (String, String) {
        let value: Value = self.json();
        let error = value
            .get("error")
            .unwrap_or_else(|| panic!("no error envelope: {value}"));
        assert_eq!(value.as_object().unwrap().len(), 1, "{value}");
        let parsed: ApiErrorResponse = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(error["code"], json!(parsed.code));
        (parsed.code, parsed.message)
    }
}

fn decode_chunked(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(&rest[..line_end]).unwrap_or("0");
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        out.extend_from_slice(&rest[start..start + size]);
        rest = &rest[(start + size + 2).min(rest.len())..];
    }
    out
}

/// Sends `head` (request line + headers, without the blank line) and `body` verbatim.
async fn raw(addr: SocketAddr, head: &str, body: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!("{head}\r\nHost: localhost\r\nConnection: close\r\n");
    if !body.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    // The server may answer (413) and stop reading before an oversized body is fully sent.
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes).await;
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response head");
    let head = String::from_utf8_lossy(&bytes[..split]).into_owned();
    let rest = &bytes[split + 4..];
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(rest)
    } else {
        rest.to_vec()
    };
    Reply { status, head, body }
}

async fn get(addr: SocketAddr, path: &str, token: Option<&str>) -> Reply {
    let auth = token
        .map(|t| format!("\r\nAuthorization: Bearer {t}"))
        .unwrap_or_default();
    raw(addr, &format!("GET {path} HTTP/1.1{auth}"), b"").await
}

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

struct Hub {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    addr: SocketAddr,
    token: String,
}

impl Hub {
    async fn start(ui: UiAssets) -> Self {
        let bus = EventBus::new("home");
        let root = PrincipalId::root();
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
        let token = bus
            .grants()
            .mint_stream_token(
                &root,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                600,
            )
            .unwrap()
            .encode_bearer()
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(ServerAdapter::with_listener(listener).unwrap().with_ui(ui));
        let supervisor = Supervisor::new(Arc::clone(&bus));
        supervisor.start_root_adapter(server).unwrap();
        let hub = Self {
            bus,
            supervisor,
            addr,
            token,
        };
        assert_eq!(get(addr, "/v1/hub", None).await.status, 200);
        hub
    }

    fn retained_schema(&self, name: &str) {
        self.bus
            .schemas()
            .register(Schema::new(schema(name), json!({})).with_retained(true))
            .unwrap();
    }

    fn emit(&self, path: &str, schema_name: &str, payload: Value) {
        self.emit_as(PrincipalId::root(), path, schema_name, payload);
    }

    fn emit_as(&self, emitter: PrincipalId, path: &str, schema_name: &str, payload: Value) {
        let thing = self.bus.paths().resolve(&p(path)).expect("registered");
        self.bus
            .emit(Event::fact(
                thing,
                p(path),
                schema(schema_name),
                payload,
                emitter,
                Origin::Adapter,
            ))
            .unwrap();
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

#[tokio::test]
async fn hub_health_and_integrations_read_the_integration_status_facts() {
    let hub = Hub::start(UiAssets::None).await;

    let info: HubInfoResponse = get(hub.addr, "/v1/hub", None).await.json();
    assert_eq!(info.name, "Totem");
    assert_eq!(info.hub_id, "home");
    assert_eq!(info.api, "v1");
    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));

    // No integration has reported yet: an empty list, and a healthy hub.
    let empty: IntegrationsResponse = get(hub.addr, "/v1/integrations", Some(&hub.token))
        .await
        .json();
    assert!(empty.integrations.is_empty());
    let health: HealthResponse = get(hub.addr, "/v1/health", None).await.json();
    assert_eq!(health.status, "ok");
    assert_eq!(
        (health.integrations.running, health.integrations.failed),
        (0, 0)
    );

    hub.retained_schema("integration.status@1");
    for id in ["hue", "zigbee"] {
        hub.bus
            .paths()
            .register(
                p(&format!("/system/integrations/{id}")),
                vec![schema("integration.status@1")],
                vec![],
            )
            .unwrap();
    }
    hub.emit(
        "/system/integrations/hue",
        "integration.status@1",
        json!({"id": "hue", "name": "Philips Hue", "state": "retrying",
               "message": "Could not reach the bridge at 192.0.2.10",
               "since_ms": 1_796_300_000_000_i64, "retry_at_ms": 1_796_300_030_000_i64}),
    );
    hub.emit(
        "/system/integrations/zigbee",
        "integration.status@1",
        json!({"id": "zigbee", "name": "Zigbee", "state": "running", "since_ms": 1_796_300_000_000_i64}),
    );

    let listed: IntegrationsResponse = get(hub.addr, "/v1/integrations", Some(&hub.token))
        .await
        .json();
    let summary: Vec<(&str, IntegrationState)> = listed
        .integrations
        .iter()
        .map(|i| (i.id.as_str(), i.state))
        .collect();
    assert_eq!(
        summary,
        [
            ("hue", IntegrationState::Retrying),
            ("zigbee", IntegrationState::Running)
        ]
    );
    assert_eq!(
        listed.integrations[0].message.as_deref(),
        Some("Could not reach the bridge at 192.0.2.10")
    );

    let health: HealthResponse = get(hub.addr, "/v1/health", None).await.json();
    assert_eq!(health.status, "degraded");
    assert_eq!(
        (health.integrations.running, health.integrations.failed),
        (1, 1)
    );

    // The authenticated listing needs a token.
    let refused = get(hub.addr, "/v1/integrations", None).await;
    assert_eq!(refused.status, 401);
    assert_eq!(refused.error().0, "missing_token");
}

#[tokio::test]
async fn devices_and_rooms_show_known_state_and_unknown_as_no_data() {
    let hub = Hub::start(UiAssets::None).await;
    for name in ["switch@1", "brightness@1", "lock@1", "smoke@1"] {
        hub.retained_schema(name);
    }
    let owner = PrincipalId::new("/adapters/hue").unwrap();
    hub.bus
        .paths()
        .register_owned(
            p("/home/kitchen/pendants"),
            vec![schema("switch@1"), schema("brightness@1")],
            vec![],
            owner.clone(),
        )
        .unwrap();
    hub.bus
        .grants()
        .add_grant(Grant::new(
            owner.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::new("/home/kitchen/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    hub.bus
        .paths()
        .register(p("/home/hall/front-door"), vec![schema("lock@1")], vec![])
        .unwrap();
    hub.bus
        .paths()
        .register(p("/home/hall/smoke-alarm"), vec![schema("smoke@1")], vec![])
        .unwrap();
    hub.emit_as(
        owner.clone(),
        "/home/kitchen/pendants",
        "switch@1",
        json!({"on": true}),
    );
    hub.emit_as(
        owner,
        "/home/kitchen/pendants",
        "brightness@1",
        json!({"level": 0.55}),
    );
    hub.emit(
        "/home/hall/smoke-alarm",
        "smoke@1",
        json!({"detected": false}),
    );

    let reply = get(hub.addr, "/v1/devices", Some(&hub.token)).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    let wire: Value = reply.json();
    let kitchen_id = hub.bus.paths().resolve(&p("/home/kitchen/pendants")).unwrap();
    assert_eq!(wire["devices"][2]["id"], json!(kitchen_id.id.to_string()));
    let devices: DevicesResponse = reply.json();
    let view: Vec<(&str, &str, DeviceKind, bool, &str)> = devices
        .devices
        .iter()
        .map(|d| {
            (
                d.name.as_str(),
                d.room.as_deref().unwrap_or("No room"),
                d.kind,
                d.available,
                d.summary.as_str(),
            )
        })
        .collect();
    assert_eq!(
        view,
        [
            ("Front Door", "Hall", DeviceKind::Lock, false, "No data"),
            ("Smoke Alarm", "Hall", DeviceKind::Sensor, true, "Clear"),
            ("Pendants", "Kitchen", DeviceKind::Light, true, "On, 55%"),
        ]
    );
    let pendants = &devices.devices[2];
    assert_eq!(pendants.integration, "hue");
    assert_eq!(pendants.state["brightness"], json!(0.55));
    assert_eq!(devices.devices[1].state["detected"], json!(false));
    assert!(devices.devices[0].state.is_empty());

    let rooms: RoomsResponse = get(hub.addr, "/v1/rooms", Some(&hub.token)).await.json();
    let rooms: Vec<(&str, &str, usize)> = rooms
        .rooms
        .iter()
        .map(|r| (r.id.as_str(), r.name.as_str(), r.device_count))
        .collect();
    assert_eq!(rooms, [("hall", "Hall", 2), ("kitchen", "Kitchen", 1)]);
}

#[tokio::test]
async fn every_failure_answers_with_the_error_envelope() {
    let hub = Hub::start(UiAssets::None).await;
    let auth = format!("Authorization: Bearer {}", hub.token);

    let missing = get(hub.addr, "/v1/devices", None).await;
    assert_eq!(missing.status, 401);
    assert_eq!(missing.error().0, "missing_token");
    assert_eq!(
        missing.header("www-authenticate").as_deref(),
        Some("Bearer")
    );

    let invalid = get(hub.addr, "/v1/devices", Some("totem_cap_not-a-token")).await;
    assert_eq!(invalid.status, 401);
    let (code, message) = invalid.error();
    assert_eq!(code, "invalid_token");
    assert!(
        !message.contains("base64") && !message.contains("totem_cap_"),
        "{message}"
    );

    let not_cap = get(hub.addr, "/v1/devices", Some("hello")).await;
    let (_, message) = not_cap.error();
    assert!(!message.contains("prefix"), "{message}");

    let unknown = get(hub.addr, "/v1/nope", Some(&hub.token)).await;
    assert_eq!(unknown.status, 404);
    assert_eq!(unknown.error().0, "not_found");

    let wrong_method = raw(
        hub.addr,
        &format!("DELETE /v1/devices HTTP/1.1\r\n{auth}"),
        b"",
    )
    .await;
    assert_eq!(wrong_method.status, 405);
    assert_eq!(wrong_method.error().0, "method_not_allowed");

    let bad_json = raw(
        hub.addr,
        &format!("POST /v1/events HTTP/1.1\r\n{auth}\r\nContent-Type: application/json"),
        b"{not json",
    )
    .await;
    assert_eq!(bad_json.status, 400);
    let (code, message) = bad_json.error();
    assert_eq!(code, "invalid_json");
    assert_eq!(message, "The request body is not valid JSON.");

    let wrong_shape = raw(
        hub.addr,
        &format!("POST /v1/events HTTP/1.1\r\n{auth}\r\nContent-Type: application/json"),
        b"{\"path\": 3}",
    )
    .await;
    assert_eq!(wrong_shape.status, 422);
    assert_eq!(wrong_shape.error().0, "invalid_body");

    let no_type = raw(
        hub.addr,
        &format!("POST /v1/events HTTP/1.1\r\n{auth}"),
        b"{}",
    )
    .await;
    assert_eq!(no_type.status, 415);
    assert_eq!(no_type.error().0, "unsupported_media_type");

    let huge = vec![b' '; totem_server::MAX_REQUEST_BODY_BYTES + 1];
    let too_large = raw(
        hub.addr,
        &format!("POST /v1/events HTTP/1.1\r\n{auth}\r\nContent-Type: application/json"),
        &huge,
    )
    .await;
    assert_eq!(too_large.status, 413);
    assert_eq!(too_large.error().0, "payload_too_large");

    let bad_id = raw(
        hub.addr,
        &format!(
            "POST /v1/approvals/not-a-uuid HTTP/1.1\r\n{auth}\r\nContent-Type: application/json"
        ),
        b"{}",
    )
    .await;
    assert_eq!(bad_id.status, 400);
    assert_eq!(bad_id.error().0, "invalid_id");

    let bad_query = get(hub.addr, "/v1/events?capacity=lots", Some(&hub.token)).await;
    assert_eq!(bad_query.status, 400);
    assert_eq!(bad_query.error().0, "invalid_query");

    let unknown_device = raw(
        hub.addr,
        &format!("POST /v1/events HTTP/1.1\r\n{auth}\r\nContent-Type: application/json"),
        br#"{"path": "/home/nowhere/lamp", "schema": "switch@1", "payload": {}}"#,
    )
    .await;
    assert_eq!(unknown_device.status, 400);
    let (code, message) = unknown_device.error();
    assert_eq!(code, "unknown_path");
    assert!(!message.contains("/home/nowhere"), "{message}");
}

/// A scratch folder holding a fake web build, removed on drop.
struct WebBuild {
    root: PathBuf,
    outside: PathBuf,
}

impl WebBuild {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!("totem-ui-{}", uuid::Uuid::now_v7()));
        let root = base.join("app");
        std::fs::create_dir_all(root.join("assets")).unwrap();
        std::fs::write(
            root.join("index.html"),
            "<!doctype html><title>Totem app</title>",
        )
        .unwrap();
        std::fs::write(root.join("assets/app_bg.wasm"), b"\0asm\x01\0\0\0").unwrap();
        std::fs::write(root.join("assets/app.js"), "export {};").unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        let outside = base.join("secret.txt");
        std::fs::write(&outside, "outside the web build").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("escape.txt")).unwrap();
        Self { root, outside }
    }
}

impl Drop for WebBuild {
    fn drop(&mut self) {
        if let Some(base) = self.outside.parent() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

#[tokio::test]
async fn without_a_web_app_the_root_page_says_how_to_add_one() {
    let hub = Hub::start(UiAssets::None).await;
    let page = get(hub.addr, "/", None).await;
    assert_eq!(page.status, 200);
    assert!(page
        .header("content-type")
        .unwrap()
        .starts_with("text/html"));
    let text = page.text();
    assert!(text.contains("web app is not installed"), "{text}");
    assert!(text.contains("ui_dir"), "{text}");
    // The API stays authenticated.
    assert_eq!(get(hub.addr, "/v1/devices", None).await.status, 401);
}

#[tokio::test]
async fn the_web_app_is_served_without_a_token_and_cannot_leave_its_folder() {
    let build = WebBuild::new();
    let hub = Hub::start(UiAssets::Dir(build.root.clone())).await;

    let index = get(hub.addr, "/", None).await;
    assert_eq!(index.status, 200);
    assert!(index.text().contains("Totem app"));

    let wasm = get(hub.addr, "/assets/app_bg.wasm", None).await;
    assert_eq!(wasm.status, 200);
    assert_eq!(
        wasm.header("content-type").as_deref(),
        Some("application/wasm")
    );
    assert_eq!(wasm.body, b"\0asm\x01\0\0\0");
    let js = get(hub.addr, "/assets/app.js", None).await;
    assert_eq!(
        js.header("content-type").as_deref(),
        Some("text/javascript; charset=utf-8")
    );

    // Single-page app routes fall back to index.html; missing files with an extension do not.
    let route = get(hub.addr, "/rooms/kitchen", None).await;
    assert_eq!(route.status, 200);
    assert!(route.text().contains("Totem app"));
    assert_eq!(get(hub.addr, "/assets/missing.js", None).await.status, 404);

    // Unknown API routes never fall through to the app.
    assert_eq!(get(hub.addr, "/v1/unknown", None).await.status, 404);

    for hostile in [
        "/../secret.txt",
        "/assets/../../secret.txt",
        "/%2e%2e/secret.txt",
        "/assets%2f..%2f..%2fsecret.txt",
        "/..%5csecret.txt",
        "/.env",
        "/escape.txt",
    ] {
        let reply = get(hub.addr, hostile, None).await;
        let text = reply.text();
        assert!(
            !text.contains("outside the web build") && !text.contains("SECRET"),
            "{hostile} leaked: {text}"
        );
        assert_ne!(reply.status, 200, "{hostile} answered 200: {text}");
    }
}

#[tokio::test]
async fn web_app_files_are_compressed_validated_and_never_stale() {
    use std::io::Read as _;

    let build = WebBuild::new();
    // A wasm big enough to be worth compressing, and a prebuilt brotli copy of the script.
    let wasm: Vec<u8> = (0..64 * 1024u32).flat_map(|i| (i % 251).to_le_bytes()).collect();
    std::fs::write(build.root.join("assets/app_bg.wasm"), &wasm).unwrap();
    let script = "export const answer = 42;\n".repeat(200);
    std::fs::write(build.root.join("assets/app.js"), &script).unwrap();
    std::fs::write(build.root.join("assets/app.js.br"), b"prebuilt brotli").unwrap();
    let hub = Hub::start(UiAssets::Dir(build.root.clone())).await;
    let get_with = |path: &'static str, extra: &'static str| async move {
        raw(hub.addr, &format!("GET {path} HTTP/1.1{extra}"), b"").await
    };

    // gzip on the fly, with an ETag, Vary and a revalidate-every-time cache policy.
    let gz = get_with("/assets/app_bg.wasm", "\r\nAccept-Encoding: gzip, deflate").await;
    assert_eq!(gz.status, 200);
    assert_eq!(gz.header("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(gz.header("vary").as_deref(), Some("accept-encoding"));
    assert_eq!(gz.header("cache-control").as_deref(), Some("no-cache"));
    assert!(gz.body.len() < wasm.len() / 2, "{} bytes", gz.body.len());
    let mut unzipped = Vec::new();
    flate2::read::GzDecoder::new(gz.body.as_slice())
        .read_to_end(&mut unzipped)
        .unwrap();
    assert_eq!(unzipped, wasm);
    let etag = gz.header("etag").expect("etag");

    // The same copy again answers 304 with no body.
    let again = raw(
        hub.addr,
        &format!("GET /assets/app_bg.wasm HTTP/1.1\r\nAccept-Encoding: gzip\r\nIf-None-Match: {etag}"),
        b"",
    )
    .await;
    assert_eq!(again.status, 304);
    assert!(again.body.is_empty());

    // Without Accept-Encoding the plain file comes back, under a different ETag.
    let plain = get_with("/assets/app_bg.wasm", "").await;
    assert_eq!(plain.header("content-encoding"), None);
    assert_eq!(plain.body, wasm);
    assert_ne!(plain.header("etag"), Some(etag));

    // A prebuilt brotli copy is used when the browser accepts brotli.
    let br = get_with("/assets/app.js", "\r\nAccept-Encoding: gzip, br").await;
    assert_eq!(br.header("content-encoding").as_deref(), Some("br"));
    assert_eq!(br.body, b"prebuilt brotli");

    // index.html is revalidated on every load, so a new build is never served stale.
    let index = get_with("/", "\r\nAccept-Encoding: gzip").await;
    assert_eq!(index.header("cache-control").as_deref(), Some("no-cache"));
    assert!(index.header("etag").is_some());
    std::fs::write(build.root.join("index.html"), "<!doctype html><title>New build</title>")
        .unwrap();
    let old_etag = index.header("etag").unwrap();
    let reloaded = raw(
        hub.addr,
        &format!("GET / HTTP/1.1\r\nIf-None-Match: {old_etag}"),
        b"",
    )
    .await;
    assert_eq!(reloaded.status, 200);
    assert!(reloaded.text().contains("New build"));
}

#[tokio::test]
async fn every_documented_operation_is_routed() {
    // The committed spec is checked against the generator in totem-protocol; this checks the
    // generator against the router, so a documented route the server lacks fails here.
    let hub = Hub::start(UiAssets::None).await;
    let auth = format!("Authorization: Bearer {}", hub.token);
    let spec = totem_protocol::openapi_spec();
    let mut checked = 0;
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            let concrete = path.replace("{id}", &uuid::Uuid::now_v7().to_string());
            // An invalid filter answers at once instead of opening a stream.
            let concrete = if path == "/v1/events" && method == "get" {
                format!("{concrete}?delivery=none")
            } else {
                concrete
            };
            let upper = method.to_ascii_uppercase();
            let reply = raw(
                hub.addr,
                &format!("{upper} {concrete} HTTP/1.1\r\n{auth}\r\nContent-Type: application/json"),
                b"{}",
            )
            .await;
            if reply.status == 404 || reply.status == 405 {
                let (code, _) = reply.error();
                assert!(
                    code != "not_found" && code != "method_not_allowed",
                    "{upper} {path} is documented but not routed"
                );
            }
            checked += 1;
        }
    }
    assert!(checked >= 14, "only {checked} operations checked");
}

/// A malformed path or schema name in `POST /v1/events` or `POST /v1/requests`, malformed JSON
/// and a body that is not JSON answer with a status the operation documents, as every other
/// route with a body does.
#[tokio::test]
async fn a_body_the_hub_cannot_use_is_answered_as_the_spec_documents() {
    let hub = Hub::start(UiAssets::None).await;
    let auth = format!("Authorization: Bearer {}", hub.token);
    let spec = totem_protocol::openapi_spec();
    let documented = |path: &str, status: u16| {
        spec["paths"][path]["post"]["responses"]
            .get(status.to_string())
            .is_some()
    };
    let cases: [(&str, &str, &[u8]); 6] = [
        ("/v1/events", "application/json", br#"{"path":"not-a-path","schema":"switch@1","payload":{"on":true}}"#),
        ("/v1/events", "application/json", br#"{"path":"/home/lamp","schema":"not-a-schema","payload":{}}"#),
        ("/v1/requests", "application/json", br#"{"path":"not-a-path","schema":"switch.toggle.request@1","payload":{}}"#),
        ("/v1/requests", "application/json", b"{"),
        ("/v1/events", "text/plain", br#"{"path":"/home/lamp"}"#),
        ("/v1/rooms", "application/json", b"{"),
    ];
    for (path, kind, body) in cases {
        let reply = raw(hub.addr, &format!("POST {path} HTTP/1.1\r\n{auth}\r\nContent-Type: {kind}"), body).await;
        let (code, _) = reply.error();
        assert!(
            documented(path, reply.status),
            "POST {path} answered {} ({code}), which its documented responses do not list",
            reply.status
        );
    }
    // Every operation that takes a body lists the statuses any body can get.
    for (path, item) in spec["paths"].as_object().expect("paths") {
        for (method, operation) in item.as_object().expect("operations") {
            if operation.get("requestBody").is_none() {
                continue;
            }
            for status in ["400", "413", "415", "422"] {
                assert!(operation["responses"].get(status).is_some(), "{method} {path} does not list {status}");
            }
        }
    }
}
