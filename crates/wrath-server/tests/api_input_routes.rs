//! What the API answers to input it cannot use: the access token is checked before anything
//! else, every refusal is the `{"error":{"code","message"}}` envelope with a plain sentence,
//! and each refusal says what was refused.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Supervisor,
};
use wrath_routines::rooms::HomeLayout;
use wrath_server::{RoomsStore, ServerAdapter};

const OWNER: &str = "/adapters/helpers";

struct Reply {
    status: u16,
    head: String,
    body: Value,
    bytes: Vec<u8>,
}

/// Sends raw bytes and reads the whole answer.
async fn raw(addr: SocketAddr, request: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.write_all(request).await;
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes).await;
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(bytes.len());
    let head = String::from_utf8_lossy(&bytes[..split]).into_owned();
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let rest = String::from_utf8_lossy(bytes.get(split + 4..).unwrap_or_default()).into_owned();
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        rest.split("\r\n").nth(1).unwrap_or_default().to_owned()
    } else {
        rest
    };
    Reply { status, head, body: serde_json::from_str(&body).unwrap_or(Value::Null),
        bytes: bytes.get(split + 4..).unwrap_or_default().to_vec() }
}

async fn send(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> Reply {
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    match body {
        Some(body) => request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )),
        None => request.push_str("\r\n"),
    }
    raw(addr, request.as_bytes()).await
}

#[derive(Default)]
struct MemoryRooms {
    layout: Mutex<HomeLayout>,
    allowed: BTreeSet<String>,
}

#[async_trait]
impl RoomsStore for MemoryRooms {
    async fn load(&self) -> Result<HomeLayout, String> {
        Ok(self.layout.lock().unwrap().clone())
    }

    async fn save(&self, layout: HomeLayout, _by: &PrincipalId) -> Result<(), String> {
        *self.layout.lock().unwrap() = layout;
        Ok(())
    }

    async fn may_change(&self, principal: &PrincipalId) -> bool {
        self.allowed.contains(principal.as_str())
    }
}

fn allow(bus: &EventBus, who: &PrincipalId, action: BusAction) {
    bus.grants()
        .add_grant(Grant::new(
            who.clone(),
            action,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
}

fn token_for(bus: &EventBus, who: &PrincipalId) -> String {
    bus.grants()
        .mint_stream_token(who, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap()
}

struct Hub {
    supervisor: Arc<Supervisor>,
    addr: SocketAddr,
    root: String,
    guest: String,
    /// May watch the switch but is refused every change to it.
    watcher: String,
    bus: Arc<EventBus>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

/// One switch, owned by an integration that answers every request the way an integration
/// answers a payload it cannot read: `adapter.error@1` with `invalid_payload` and its own
/// technical words.
async fn start() -> Hub {
    let bus = EventBus::new("home");
    bus.grants().set_policy_active(true);
    let root = PrincipalId::root();
    let owner = PrincipalId::new(OWNER).unwrap();
    let guest = PrincipalId::new("/principals/visitor").unwrap();
    bus.grants().register_principal(guest.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        allow(&bus, &root, action);
        allow(&bus, &guest, action);
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        allow(&bus, &owner, action);
    }
    let watcher = PrincipalId::new("/principals/watcher").unwrap();
    bus.grants().register_principal(watcher.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    allow(&bus, &watcher, BusAction::Receive);
    bus.grants()
        .add_grant(Grant::new(
            watcher.clone(),
            BusAction::Request,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Deny,
            PrincipalId::root(),
        ))
        .unwrap();
    let switch = SchemaName::parse("switch@1").unwrap();
    let error = SchemaName::parse("adapter.error@1").unwrap();
    bus.schemas().register(Schema::new(switch.clone(), json!({})).with_retained(true)).unwrap();
    bus.schemas().register(Schema::new(error.clone(), json!({}))).unwrap();
    bus.paths()
        .register_owned(Path::new("/helpers/only").unwrap(), vec![switch.clone()], vec![switch], owner.clone())
        .unwrap();
    let requests = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::new("/helpers/**").unwrap()), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 16 },
    ));
    let integration_bus = Arc::clone(&bus);
    tokio::spawn(async move {
        while let Some(delivery) = requests.recv().await {
            let event = delivery.event;
            if !matches!(event.kind, EventKind::Request { .. }) {
                continue;
            }
            // Switching off is a change the integration could not keep on disk.
            let answer = if event.payload["on"] == json!(false) {
                json!({"ok": false, "code": "not_kept", "message": format!("handler error (not_kept): {NOT_KEPT}")})
            } else {
                json!({"ok": false, "code": "invalid_payload", "message": "json serialization/deserialization error: invalid type: string \"yes\", expected a boolean"})
            };
            let _ = integration_bus.emit(Event::response_to(
                &event,
                error.clone(),
                answer,
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });
    let store = Arc::new(MemoryRooms::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = ServerAdapter::with_listener(listener)
        .unwrap()
        .with_rooms(store as Arc<dyn RoomsStore>)
        .with_snapshots(Arc::new(Frames));
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(Arc::new(server)).unwrap();
    let hub = Hub { supervisor, addr, root: token_for(&bus, &root), guest: token_for(&bus, &guest),
        watcher: token_for(&bus, &watcher),
        bus,
    };
    assert_eq!(send(addr, "GET", "/v1/devices", Some(&hub.root), None).await.status, 200);
    hub
}

impl Hub {
    fn id_of(&self, path: &str) -> String {
        self.bus.paths().resolve(&Path::new(path).unwrap()).unwrap().id.to_string()
    }
}

#[tokio::test]
async fn every_registered_method_is_mounted_with_the_documented_access() {
    let hub = start().await;
    let spec = wrath_protocol::openapi_spec();
    for route in wrath_protocol::routes::ALL_ROUTES {
        let method = route.method.as_str();
        let operation = &spec["paths"][route.path][method.to_ascii_lowercase()];
        let path = route.path.replace("{id}", "sample").replace("{pairing_id}", "sample");
        let reply = send(hub.addr, method, &path, None, None).await;
        let expected = if operation["security"].is_array() { 401 } else { 200 };
        assert_eq!(reply.status, expected, "{method} {path}: {}", reply.body);
    }
}

#[tokio::test]
async fn a_request_with_no_token_is_told_to_sign_in_before_anything_is_read() {
    let hub = start().await;
    let decision = r#"{"correlation_id":"0190a5c4-7d1e-7b3a-9f00-2c5e8d1a4b6f","payload_hash":"x","expires_at":"2026-01-01T00:00:00Z","approved":true}"#;
    for (method, path, body) in [
        ("POST", "/v1/rooms", Some("{}")),
        ("POST", "/v1/rooms", Some("{bad")),
        ("POST", "/v1/approvals/not-a-uuid", Some(decision)),
        ("GET", "/v1/events?capacity=abc", None),
        ("POST", "/v1/events", Some("{}")),
        ("POST", "/v1/requests", Some("{}")),
        ("PATCH", "/v1/devices/not-an-id", Some("{}")),
        ("PUT", "/v1/devices/not-an-id/room", Some("[]")),
        ("PATCH", "/v1/rooms/kitchen", Some("{bad")),
    ] {
        let reply = send(hub.addr, method, path, None, body).await;
        assert_eq!(reply.status, 401, "{method} {path}: {}", reply.body);
        assert_eq!(reply.body["error"]["code"], "missing_token", "{method} {path}");
    }
    // The open routes stay open.
    for path in ["/v1/hub", "/v1/health", "/v1/openapi.json"] {
        assert_eq!(send(hub.addr, "GET", path, None, None).await.status, 200, "{path}");
    }
}

#[tokio::test]
async fn a_payload_the_device_cannot_read_is_a_422_in_plain_words() {
    let hub = start().await;
    let reply = send(
        hub.addr,
        "POST",
        "/v1/requests",
        Some(&hub.root),
        Some(r#"{"path":"/helpers/only","schema":"switch@1","payload":{"on":"yes"}}"#),
    )
    .await;
    assert_eq!(reply.status, 422, "{}", reply.body);
    assert_eq!(reply.body["error"]["code"], "invalid_payload", "{}", reply.body);
    let message = reply.body["error"]["message"].as_str().unwrap();
    assert!(!message.contains("serialization"), "{message}");
    assert!(!message.contains("expected a boolean"), "{message}");
}

const NOT_KEPT: &str = "The hub could not keep that change: it may not write to its data folder /srv/wrath. Nothing was changed. Let the hub's user write to that folder, then make the change again.";

#[tokio::test]
async fn a_change_the_hub_could_not_keep_is_refused_in_the_integrations_own_sentence() {
    let hub = start().await;
    let reply = send(
        hub.addr,
        "POST",
        "/v1/requests",
        Some(&hub.root),
        Some(r#"{"path":"/helpers/only","schema":"switch@1","payload":{"on":false}}"#),
    )
    .await;
    assert_eq!(reply.status, 503, "{}", reply.body);
    assert_eq!(reply.body["error"]["code"], "not_kept", "{}", reply.body);
    assert_eq!(reply.body["error"]["message"], NOT_KEPT, "{}", reply.body);
}

#[tokio::test]
async fn a_refused_change_is_a_403_in_plain_words_never_a_200() {
    let hub = start().await;
    let reply = send(
        hub.addr,
        "POST",
        "/v1/requests",
        Some(&hub.watcher),
        Some(r#"{"path":"/helpers/only","schema":"switch@1","payload":{"on":true}}"#),
    )
    .await;
    assert_eq!(reply.status, 403, "{}", reply.body);
    assert_eq!(reply.body["error"]["code"], "not_allowed", "{}", reply.body);
    let message = reply.body["error"]["message"].as_str().unwrap();
    for internal in ["grant", "principal", "denied by", "/principals/"] {
        assert!(!message.contains(internal), "{message}");
    }
    assert!(message.contains("access"), "{message}");
}

#[tokio::test]
async fn too_long_an_address_or_too_many_headers_is_answered_in_the_envelope() {
    let hub = start().await;
    let long = format!("GET /v1/rooms?{}=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "a".repeat(100_000));
    let reply = raw(hub.addr, long.as_bytes()).await;
    assert_eq!(reply.status, 414, "{}", reply.head);
    assert_eq!(reply.body["error"]["code"], "uri_too_long", "{}", reply.head);
    assert!(reply.head.to_ascii_lowercase().contains("content-type: application/json"), "{}", reply.head);

    let big = format!("GET /v1/rooms HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\n\r\n", "a".repeat(1_000_000));
    let reply = raw(hub.addr, big.as_bytes()).await;
    assert_eq!(reply.status, 431, "{}", reply.head);
    assert_eq!(reply.body["error"]["code"], "headers_too_large", "{}", reply.head);

    let bad = raw(hub.addr, b"GET /v1/rooms HTTP/1.1\r\nHost: x\r\nBad Header: y\r\n\r\n").await;
    assert_eq!(bad.status, 400, "{}", bad.head);
    assert_eq!(bad.body["error"]["code"], "bad_request", "{}", bad.head);

    // The hub still answers normally afterwards.
    assert_eq!(send(hub.addr, "GET", "/v1/rooms", Some(&hub.root), None).await.status, 200);
}

#[tokio::test]
async fn each_refusal_says_what_was_refused() {
    let hub = start().await;
    let id = hub.id_of("/helpers/only");
    let renamed = send(hub.addr, "PATCH", &format!("/v1/devices/{id}"), Some(&hub.guest), Some(r#"{"name":"Mine"}"#)).await;
    assert_eq!(renamed.status, 403);
    let message = renamed.body["error"]["message"].as_str().unwrap();
    assert!(message.contains("renaming devices"), "{message}");
    assert!(!message.contains("rooms"), "{message}");
    let moved = send(hub.addr, "PUT", &format!("/v1/devices/{id}/room"), Some(&hub.guest), Some(r#"{"room_id":null}"#)).await;
    assert_eq!(moved.status, 403);
    assert!(moved.body["error"]["message"].as_str().unwrap().contains("rooms"), "{}", moved.body);

    // The hub's own token may emit, but a device's state is reported by its integration.
    let emitted = send(
        hub.addr,
        "POST",
        "/v1/events",
        Some(&hub.root),
        Some(r#"{"path":"/helpers/only","schema":"switch@1","payload":{"on":true}}"#),
    )
    .await;
    assert_eq!(emitted.status, 403, "{}", emitted.body);
    assert_eq!(emitted.body["error"]["code"], "not_owner", "{}", emitted.body);
    let message = emitted.body["error"]["message"].as_str().unwrap();
    assert!(!message.contains("token"), "{message}");
    assert!(message.contains("integration"), "{message}");
}

#[tokio::test]
async fn scoped_statistics_check_visibility_and_span_before_recorder_access() {
    let hub = start().await;
    let route = "/v1/statistics";
    let body = r#"{"path":"/helpers/only","bucket":"1h"}"#;
    assert_eq!(
        send(hub.addr, "POST", route, None, Some(body)).await.status,
        401
    );
    for (bucket, to) in [
        ("5m", "2026-01-02"),
        ("1h", "2026-01-08"),
        ("1d", "2026-04-01"),
    ] {
        let query = json!({"path":"/helpers/only","bucket":bucket,
            "from":"2026-01-01T00:00:00Z","to":format!("{to}T00:00:01Z")});
        let reply = send(
            hub.addr,
            "POST",
            route,
            Some(&hub.root),
            Some(&query.to_string()),
        )
        .await;
        assert_eq!(reply.status, 400, "{}", reply.body);
    }
    let agent = PrincipalId::new("/principals/limited").unwrap();
    hub.bus.grants().register_principal(
        agent.clone(),
        PrincipalKind::LlmAgent,
        SubscriberClass::Agent,
    );
    let lock = SchemaName::parse("lock@1").unwrap();
    let battery = SchemaName::parse("battery@1").unwrap();
    hub.bus
        .schemas()
        .register(
            Schema::new(lock.clone(), json!({})).with_safety(wrath_core::SafetyClass::Critical),
        )
        .unwrap();
    hub.bus
        .schemas()
        .register(Schema::new(battery.clone(), json!({})))
        .unwrap();
    let door = hub
        .bus
        .paths()
        .register_owned(
            Path::new("/helpers/door").unwrap(),
            vec![lock, battery.clone()],
            vec![],
            PrincipalId::new(OWNER).unwrap(),
        )
        .unwrap();
    hub.bus
        .grants()
        .add_grant(Grant::new(
            agent.clone(),
            BusAction::Receive,
            GrantTarget::Thing(door),
            SchemaPattern::Exact(battery),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let token = token_for(&hub.bus, &agent);
    let protected = send(
        hub.addr,
        "POST",
        route,
        Some(&token),
        Some(r#"{"path":"/helpers/door","bucket":"1d"}"#),
    )
    .await;
    assert_eq!(protected.status, 404, "{}", protected.body);
    let hidden = send(hub.addr, "POST", route, Some(&token), Some(body)).await;
    assert_eq!(hidden.status, 404);
    assert!(!hidden.body.to_string().contains("/helpers/only"));
    let disabled = send(hub.addr, "POST", route, Some(&hub.root), Some(body)).await;
    assert_eq!(disabled.body["error"]["code"], "recorder_disabled");
}

#[tokio::test]
async fn snapshots_check_tokens_and_hide_non_cameras() {
    let hub = start().await;
    let route = format!("/v1/devices/{}/snapshot", hub.id_of("/helpers/only"));
    assert_eq!(send(hub.addr, "GET", &route, None, None).await.status, 401);
    assert_eq!(send(hub.addr, "GET", &route, Some(&hub.root), None).await.status, 404);
}

struct Frames;

#[async_trait]
impl wrath_server::SnapshotFetcher for Frames {
    async fn fetch(&self, fact: &Event) -> Option<Vec<u8>> {
        assert_eq!(fact.emitter.as_str(), OWNER);
        Some(match fact.payload["frame"].as_str()? {
            "bad" => b"not a JPEG".to_vec(),
            "large" => {
                let mut bytes = vec![0; wrath_server::MAX_SNAPSHOT_BYTES + 1];
                bytes[..3].copy_from_slice(&[0xff, 0xd8, 0xff]);
                bytes[wrath_server::MAX_SNAPSHOT_BYTES - 1..].copy_from_slice(&[0xff, 0xd9]);
                bytes
            }
            _ => vec![0xff, 0xd8, 0xff, 0xe0, 0, 2, 0xff, 0xd9],
        })
    }
}

#[tokio::test]
async fn snapshots_require_receive_and_return_only_bounded_private_jpegs() {
    let hub = start().await;
    let schema = SchemaName::parse("camera.snapshot@1").unwrap();
    hub.bus.schemas().register(Schema::new(schema.clone(), json!({})).with_retained(true)).unwrap();
    let path = Path::new("/helpers/camera").unwrap();
    let owner = PrincipalId::new(OWNER).unwrap();
    let id = hub.bus.paths().register_owned(path.clone(), vec![schema.clone(), SchemaName::parse("switch@1").unwrap()], vec![], owner.clone()).unwrap();
    let route = format!("/v1/devices/{}/snapshot", id.id);
    let limited = hub.bus.grants().mint_stream_token(&PrincipalId::root(), GrantTarget::Thing(id),
        SchemaPattern::Exact(SchemaName::parse("switch@1").unwrap()), 600).unwrap().encode_bearer().unwrap();
    assert_eq!(send(hub.addr, "GET", &route, Some(&hub.root), None).await.status, 404);
    for frame in ["bad", "large", "valid"] {
        hub.bus.emit(Event::fact(id, path.clone(), schema.clone(), json!({"frame":frame}), owner.clone(), Origin::Adapter)).unwrap();
        assert_eq!(send(hub.addr, "GET", &route, Some(&limited), None).await.status, 404);
        let reply = send(hub.addr, "GET", &route, Some(&hub.root), None).await;
        if frame == "valid" {
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert!(reply.head.to_lowercase().contains("content-type: image/jpeg"));
            assert!(reply.head.to_lowercase().contains("cache-control: no-store"));
            assert_eq!(reply.bytes, [0xff, 0xd8, 0xff, 0xe0, 0, 2, 0xff, 0xd9]);
        } else {
            assert_eq!(reply.status, 404);
        }
    }
}
