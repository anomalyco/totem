//! The integration routes: who may call them, how they map to [`IntegrationAdmin`], and the
//! error envelope with `field`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::http::StatusCode;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_core::{
    BusAction, EventBus, Grant, GrantEffect, GrantTarget, PathGlob, PrincipalId, PrincipalKind,
    SchemaPattern, SubscriberClass, Supervisor,
};
use totem_protocol::{
    AddIntegrationRequest, CatalogResponse, ChangeIntegrationRequest, ContinuePairingRequest,
    FoundResponse, HomekitPairingResponse, IntegrationChangeResponse, IntegrationSettings,
    IntegrationState, IntegrationStatus, PairingIntegration, PairingResponse, PairingState,
    RemovedIntegrationResponse, SettingsSource,
};
use totem_server::{AdminError, AdminResult, IntegrationAdmin, ServerAdapter};

/// Records every call and answers with fixed data.
#[derive(Default)]
struct FakeAdmin {
    calls: Mutex<Vec<String>>,
}

impl FakeAdmin {
    fn record(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }

    fn status(id: &str) -> IntegrationStatus {
        IntegrationStatus {
            id: id.to_string(),
            name: "Weather".to_string(),
            state: IntegrationState::Running,
            message: None,
            since_ms: 1,
            retry_at_ms: None,
        }
    }

    fn pairing(id: &str, status: PairingState) -> PairingResponse {
        PairingResponse {
            pairing_id: "p_test".to_string(),
            integration: PairingIntegration::Id(id.to_string()),
            status,
            expires_ms: 2,
            step: None,
            error: None,
        }
    }
}

#[async_trait]
impl IntegrationAdmin for FakeAdmin {
    async fn catalog(&self) -> AdminResult<CatalogResponse> {
        self.record("catalog".into());
        Ok(CatalogResponse {
            integrations: Vec::new(),
        })
    }

    async fn found(&self) -> AdminResult<FoundResponse> {
        self.record("found".into());
        Ok(FoundResponse { found: Vec::new() })
    }

    async fn settings(&self, id: &str) -> AdminResult<IntegrationSettings> {
        self.record(format!("settings {id}"));
        Ok(IntegrationSettings {
            id: id.into(),
            source: SettingsSource::App,
            enabled: true,
            values: Default::default(),
            secrets: Default::default(),
        })
    }

    async fn add(&self, id: &str, request: AddIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        self.record(format!("add {id} {}", Value::Object(request.values)));
        if id == "mqtt" {
            return Err(AdminError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "host_not_local",
                "Enter an address on your home network, like 192.168.1.20.",
            )
            .with_field("host"));
        }
        Ok(IntegrationChangeResponse {
            integration: Self::status(id),
            source: SettingsSource::App,
            kept: None,
        })
    }

    async fn change(&self, id: &str, request: ChangeIntegrationRequest) -> AdminResult<IntegrationChangeResponse> {
        self.record(format!("change {id} {:?}", request.enabled));
        Ok(IntegrationChangeResponse {
            integration: Self::status(id),
            source: SettingsSource::App,
            kept: None,
        })
    }

    async fn remove(&self, id: &str) -> AdminResult<RemovedIntegrationResponse> {
        self.record(format!("remove {id}"));
        Ok(RemovedIntegrationResponse {
            id: id.into(),
            removed: true,
        })
    }

    async fn start_pairing(&self, id: &str, _request: AddIntegrationRequest) -> AdminResult<PairingResponse> {
        self.record(format!("start_pairing {id}"));
        Ok(Self::pairing(id, PairingState::Waiting))
    }

    async fn pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse> {
        self.record(format!("pairing {pairing_id}"));
        Ok(Self::pairing("hue", PairingState::Waiting))
    }

    async fn continue_pairing(&self, pairing_id: &str, _request: ContinuePairingRequest) -> AdminResult<PairingResponse> {
        self.record(format!("continue {pairing_id}"));
        Ok(Self::pairing("hue", PairingState::Pairing))
    }

    async fn cancel_pairing(&self, pairing_id: &str) -> AdminResult<PairingResponse> {
        self.record(format!("cancel {pairing_id}"));
        Ok(Self::pairing("hue", PairingState::Cancelled))
    }

    async fn homekit_pairing(&self) -> AdminResult<HomekitPairingResponse> {
        self.record("homekit".into());
        Ok(HomekitPairingResponse {
            setup_code: "482-91-375".into(),
            setup_uri: "X-HM://0023ISYWYTOTM".into(),
            paired: false,
            locked: false,
        })
    }
}

struct Reply {
    status: u16,
    body: Value,
}

async fn send(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(body) = body {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
    } else {
        request.push_str("\r\n");
    }
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes).await;
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&bytes[..split]).into_owned();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let rest = &bytes[split + 4..];
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let text = String::from_utf8_lossy(rest).into_owned();
        let mut lines = text.split("\r\n");
        lines.next();
        lines.next().unwrap_or_default().to_string()
    } else {
        String::from_utf8_lossy(rest).into_owned()
    };
    Reply {
        status,
        body: serde_json::from_str(&body).unwrap_or(Value::Null),
    }
}

struct Hub {
    supervisor: Arc<Supervisor>,
    addr: SocketAddr,
    root: String,
    member: String,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

fn token_for(bus: &EventBus, who: &PrincipalId) -> String {
    for action in [BusAction::Emit, BusAction::Receive] {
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
    bus.grants()
        .mint_stream_token(who, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap()
}

async fn start(admin: Option<Arc<FakeAdmin>>) -> Hub {
    let bus = EventBus::new("home");
    let alice = PrincipalId::new("/principals/alice").unwrap();
    bus.grants()
        .register_principal(alice.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    let root = token_for(&bus, &PrincipalId::root());
    let member = token_for(&bus, &alice);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = ServerAdapter::with_listener(listener).unwrap();
    if let Some(admin) = admin {
        server = server.with_integration_admin(admin as Arc<dyn IntegrationAdmin>);
    }
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(Arc::new(server)).unwrap();
    // The listener is bound already, so the first request is served.
    assert_eq!(send(addr, "GET", "/v1/hub", None, None).await.status, 200);
    Hub {
        supervisor,
        addr,
        root,
        member,
    }
}

#[tokio::test]
async fn without_an_admin_every_route_says_not_available() {
    let hub = start(None).await;
    for (method, path) in [
        ("GET", "/v1/integrations/catalog"),
        ("GET", "/v1/integrations/found"),
        ("POST", "/v1/integrations/weather"),
        ("GET", "/v1/integrations/homekit/pairing"),
    ] {
        let reply = send(hub.addr, method, path, Some(&hub.root), Some("{}")).await;
        assert_eq!(reply.status, 501, "{method} {path}");
        assert_eq!(reply.body["error"]["code"], "not_available");
    }
}

#[tokio::test]
async fn only_the_hubs_own_token_may_manage_integrations() {
    let admin = Arc::new(FakeAdmin::default());
    let hub = start(Some(Arc::clone(&admin))).await;

    let reply = send(hub.addr, "GET", "/v1/integrations/catalog", None, None).await;
    assert_eq!((reply.status, reply.body["error"]["code"].as_str()), (401, Some("missing_token")));

    for (method, path) in [
        ("GET", "/v1/integrations/catalog"),
        ("GET", "/v1/integrations/found"),
        ("GET", "/v1/integrations/weather/settings"),
        ("POST", "/v1/integrations/weather"),
        ("PATCH", "/v1/integrations/weather"),
        ("DELETE", "/v1/integrations/weather"),
        ("POST", "/v1/integrations/hue/pairing"),
        ("GET", "/v1/integrations/pairing/p_test"),
        ("POST", "/v1/integrations/pairing/p_test"),
        ("DELETE", "/v1/integrations/pairing/p_test"),
        ("GET", "/v1/integrations/homekit/pairing"),
    ] {
        let reply = send(hub.addr, method, path, Some(&hub.member), Some("{}")).await;
        assert_eq!(reply.status, 403, "{method} {path}");
        assert_eq!(reply.body["error"]["code"], "root_only");
    }
    assert!(admin.calls.lock().unwrap().is_empty(), "a member never reaches the hub");
}

#[tokio::test]
async fn routes_reach_the_admin_with_the_right_status() {
    let admin = Arc::new(FakeAdmin::default());
    let hub = start(Some(Arc::clone(&admin))).await;
    let root = Some(hub.root.as_str());

    let cases = [
        ("GET", "/v1/integrations/catalog", None, 200, "catalog"),
        ("GET", "/v1/integrations/found", None, 200, "found"),
        ("GET", "/v1/integrations/weather/settings", None, 200, "settings weather"),
        ("POST", "/v1/integrations/weather", Some(r#"{"values":{"latitude":52.37},"found_id":null}"#), 201, r#"add weather {"latitude":52.37}"#),
        ("PATCH", "/v1/integrations/weather", Some(r#"{"enabled":false}"#), 200, "change weather Some(false)"),
        ("DELETE", "/v1/integrations/weather", None, 200, "remove weather"),
        ("POST", "/v1/integrations/hue/pairing", Some(r#"{"values":{"host":"192.168.1.10"}}"#), 201, "start_pairing hue"),
        ("POST", "/v1/integrations/homekit/pairing", Some("{}"), 201, "start_pairing homekit"),
        ("GET", "/v1/integrations/pairing/p_7Hc2", None, 200, "pairing p_7Hc2"),
        ("POST", "/v1/integrations/pairing/p_7Hc2", Some(r#"{"values":{}}"#), 202, "continue p_7Hc2"),
        ("DELETE", "/v1/integrations/pairing/p_7Hc2", None, 200, "cancel p_7Hc2"),
        ("GET", "/v1/integrations/homekit/pairing", None, 200, "homekit"),
    ];
    for (method, path, body, status, call) in cases {
        let reply = send(hub.addr, method, path, root, body).await;
        assert_eq!(reply.status, status, "{method} {path}: {}", reply.body);
        assert_eq!(admin.calls.lock().unwrap().last().map(String::as_str), Some(call));
    }

    // The status list route is unchanged.
    let reply = send(hub.addr, "GET", "/v1/integrations", root, None).await;
    assert_eq!(reply.status, 200);
    assert!(reply.body["integrations"].is_array());
}

#[tokio::test]
async fn errors_use_the_envelope_and_name_the_field() {
    let admin = Arc::new(FakeAdmin::default());
    let hub = start(Some(Arc::clone(&admin))).await;
    let root = Some(hub.root.as_str());

    let reply = send(hub.addr, "POST", "/v1/integrations/mqtt", root, Some(r#"{"values":{"host":"8.8.8.8"}}"#)).await;
    assert_eq!(reply.status, 422);
    assert_eq!(
        reply.body,
        json!({"error":{"code":"host_not_local","message":"Enter an address on your home network, like 192.168.1.20.","field":"host"}})
    );

    let calls = admin.calls.lock().unwrap().len();
    let reply = send(hub.addr, "POST", "/v1/integrations/weather", root, Some("{not json")).await;
    assert_eq!((reply.status, reply.body["error"]["code"].as_str()), (400, Some("invalid_json")));
    assert!(reply.body["error"].get("field").is_none());
    let reply = send(hub.addr, "PUT", "/v1/integrations/weather", root, Some("{}")).await;
    assert_eq!((reply.status, reply.body["error"]["code"].as_str()), (405, Some("method_not_allowed")));
    assert_eq!(admin.calls.lock().unwrap().len(), calls, "refused requests never reach the hub");
}
