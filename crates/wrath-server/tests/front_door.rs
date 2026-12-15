//! The hub's front door, end to end over real sockets: which `Host` names it answers to,
//! cross-site changes, the headers every answer carries, and how it treats clients that are
//! slow, stuck or too big.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wrath_core::{EventBus, Supervisor};
use wrath_server::{ServerAdapter, UiAssets};

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<String> {
        let wanted = format!("{}:", name.to_ascii_lowercase());
        self.head.lines().find_map(|line| {
            line.to_ascii_lowercase()
                .starts_with(&wanted)
                .then(|| line[wanted.len()..].trim().to_string())
        })
    }
}

/// Sends `raw` (a whole HTTP/1.1 request) and reads the reply until the server closes.
async fn exchange(addr: SocketAddr, raw: &str) -> Reply {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw.as_bytes()).await.expect("write");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.expect("read");
    let text = String::from_utf8_lossy(&bytes).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    Reply {
        status,
        head: head.to_string(),
        body: body.to_string(),
    }
}

fn request(method: &str, path: &str, host: &str, extra: &[&str], body: &str) -> String {
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for line in extra {
        raw.push_str(line);
        raw.push_str("\r\n");
    }
    if !body.is_empty() || method == "POST" {
        raw.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    raw.push_str("\r\n");
    raw.push_str(body);
    raw
}

async fn get(addr: SocketAddr, path: &str, host: &str) -> Reply {
    exchange(addr, &request("GET", path, host, &[], "")).await
}

struct Hub {
    addr: SocketAddr,
    _supervisor: Arc<Supervisor>,
    _ui: Option<TempUi>,
}

struct TempUi(std::path::PathBuf);

impl Drop for TempUi {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_ui() -> TempUi {
    let dir = std::env::temp_dir().join(format!("wrath-front-door-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("ui dir");
    std::fs::write(
        dir.join("index.html"),
        "<!doctype html>\n<title>t</title>\n<script>document.title = 'x';</script>\n\
         <script type=\"module\" src=\"app.js\"></script>\n<p>hello</p>\n",
    )
    .expect("index");
    std::fs::write(dir.join("app.js"), "export default 1;\n").expect("app.js");
    TempUi(dir)
}

async fn start(adapter: impl FnOnce(TcpListener) -> ServerAdapter, with_ui: bool) -> Hub {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let ui = with_ui.then(temp_ui);
    let mut server = adapter(listener);
    if let Some(ui) = &ui {
        server = server.with_ui(UiAssets::Dir(ui.0.clone()));
    }
    let bus = Arc::new(EventBus::new("front-door"));
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor
        .start_root_adapter(Arc::new(server))
        .expect("start server");
    let hub = get(addr, "/v1/hub", "localhost").await;
    assert_eq!(hub.status, 200, "server did not come up: {}", hub.body);
    Hub {
        addr,
        _supervisor: supervisor,
        _ui: ui,
    }
}

async fn plain_hub() -> Hub {
    start(
        |listener| ServerAdapter::with_listener(listener).expect("adapter"),
        true,
    )
    .await
}

#[tokio::test]
async fn a_name_the_hub_is_not_known_by_is_refused() {
    let hub = plain_hub().await;
    let port = hub.addr.port();
    for (path, host) in [
        ("/v1/health", format!("evil.example:{port}")),
        ("/v1/hub", "evil.example".to_string()),
        ("/v1/openapi.json", format!("rebind.attacker.test:{port}")),
        ("/", format!("evil.example:{port}")),
        ("/devices", format!("EVIL.example.:{port}")),
    ] {
        let reply = get(hub.addr, path, &host).await;
        assert_eq!(reply.status, 421, "{path} with Host {host}: {}", reply.head);
        assert!(
            reply.body.contains("allowed_hosts"),
            "the refusal says how to allow the name: {}",
            reply.body
        );
        assert!(
            !reply.body.contains("hub_id"),
            "nothing of the hub leaks: {}",
            reply.body
        );
    }
    // The API's refusal is the JSON error envelope; the web app's is plain text.
    let api = get(hub.addr, "/v1/health", "evil.example").await;
    assert!(
        api.body.contains("\"code\":\"unknown_host\""),
        "{}",
        api.body
    );
    let page = get(hub.addr, "/", "evil.example").await;
    assert_eq!(
        page.header("content-type").as_deref(),
        Some("text/plain; charset=utf-8")
    );
}

#[tokio::test]
async fn loopback_names_and_addresses_are_answered() {
    let hub = plain_hub().await;
    let port = hub.addr.port();
    for host in [
        "localhost".to_string(),
        format!("localhost:{port}"),
        format!("LocalHost.:{port}"),
        format!("app.localhost:{port}"),
        format!("127.0.0.1:{port}"),
        "127.0.0.1".to_string(),
        format!("[::1]:{port}"),
    ] {
        let reply = get(hub.addr, "/v1/health", &host).await;
        assert_eq!(reply.status, 200, "Host {host}: {}", reply.head);
    }
}

#[tokio::test]
async fn a_request_with_no_host_or_two_hosts_or_a_foreign_target_is_refused() {
    let hub = plain_hub().await;
    let none = exchange(
        hub.addr,
        "GET /v1/health HTTP/1.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(none.status == 400 || none.status == 421, "{}", none.head);
    let two = exchange(
        hub.addr,
        "GET /v1/health HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(two.status == 400 || two.status == 421, "{}", two.head);
    let absolute = exchange(
        hub.addr,
        "GET http://evil.example/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(absolute.status, 421, "{}", absolute.head);
}

#[tokio::test]
async fn a_change_sent_from_another_site_is_refused_and_no_other_origin_is_allowed() {
    let hub = plain_hub().await;
    let port = hub.addr.port();
    for origin in [
        "https://evil.example",
        "null",
        "http://203.0.113.9",
        &format!("http://localhost:{}", port.wrapping_add(1)),
    ] {
        let reply = exchange(
            hub.addr,
            &request(
                "POST",
                "/v1/requests",
                &format!("localhost:{port}"),
                &[
                    &format!("Origin: {origin}"),
                    "Authorization: Bearer whatever",
                ],
                "{}",
            ),
        )
        .await;
        assert_eq!(reply.status, 403, "Origin {origin}: {}", reply.head);
        assert!(
            reply.body.contains("\"code\":\"cross_site\""),
            "{}",
            reply.body
        );
    }
    // The page's own origin is a change from the hub's own app: it reaches the route (which
    // checks the access token first, and there is none).
    let same = exchange(
        hub.addr,
        &request(
            "POST",
            "/v1/requests",
            &format!("localhost:{port}"),
            &[&format!("Origin: http://localhost:{port}")],
            "{}",
        ),
    )
    .await;
    assert_eq!(same.status, 401, "{}", same.head);
    assert!(!same.body.contains("cross_site"), "{}", same.body);

    // A preflight from another site gets no CORS permission, and neither does a read.
    let preflight = exchange(
        hub.addr,
        &request(
            "OPTIONS",
            "/v1/requests",
            "localhost",
            &[
                "Origin: https://evil.example",
                "Access-Control-Request-Method: POST",
                "Access-Control-Request-Headers: authorization",
            ],
            "",
        ),
    )
    .await;
    let read = exchange(
        hub.addr,
        &request(
            "GET",
            "/v1/health",
            "localhost",
            &["Origin: https://evil.example"],
            "",
        ),
    )
    .await;
    for reply in [&preflight, &read] {
        assert!(
            !reply
                .head
                .to_ascii_lowercase()
                .contains("access-control-allow"),
            "{}",
            reply.head
        );
    }
}

#[tokio::test]
async fn every_answer_forbids_framing_and_sniffing() {
    let hub = plain_hub().await;
    for path in [
        "/",
        "/devices",
        "/app.js",
        "/missing.css",
        "/v1/health",
        "/v1/devices",
        "/v1/nope",
    ] {
        let reply = get(hub.addr, path, "localhost").await;
        assert_eq!(
            reply.header("x-frame-options").as_deref(),
            Some("DENY"),
            "{path}"
        );
        let csp = reply.header("content-security-policy").unwrap_or_default();
        assert!(csp.contains("frame-ancestors 'none'"), "{path}: {csp}");
        assert_eq!(
            reply.header("x-content-type-options").as_deref(),
            Some("nosniff"),
            "{path}"
        );
        assert_eq!(
            reply.header("referrer-policy").as_deref(),
            Some("no-referrer"),
            "{path}"
        );
    }
    let refused = get(hub.addr, "/v1/health", "evil.example").await;
    assert_eq!(refused.header("x-frame-options").as_deref(), Some("DENY"));
}

#[tokio::test]
async fn the_app_page_policy_lets_its_own_scripts_and_wasm_run_and_nothing_else() {
    let hub = plain_hub().await;
    let page = get(hub.addr, "/", "localhost").await;
    let csp = page.header("content-security-policy").expect("csp");
    assert!(csp.contains("default-src 'self'"), "{csp}");
    assert!(csp.contains("'wasm-unsafe-eval'"), "{csp}");
    assert!(!csp.contains("'unsafe-eval'"), "{csp}");
    // The inline script is allowed by its hash, not by allowing every inline script.
    use base64::Engine as _;
    use sha2::Digest as _;
    let hash = base64::engine::general_purpose::STANDARD
        .encode(sha2::Sha256::digest(b"document.title = 'x';"));
    let script_src = csp
        .split(';')
        .find(|part| part.trim().starts_with("script-src"))
        .expect("script-src");
    assert!(script_src.contains(&format!("'sha256-{hash}'")), "{csp}");
    assert!(!script_src.contains("'unsafe-inline'"), "{csp}");
    // API answers allow nothing at all.
    let api = get(hub.addr, "/v1/health", "localhost").await;
    let api_csp = api.header("content-security-policy").expect("csp");
    assert!(api_csp.contains("default-src 'none'"), "{api_csp}");
    assert_eq!(api.header("cache-control").as_deref(), Some("no-store"));
}

#[tokio::test]
async fn head_reports_the_length_get_would_send() {
    let hub = plain_hub().await;
    for path in ["/", "/app.js", "/missing.css", "/devices"] {
        let got = get(hub.addr, path, "localhost").await;
        let head = exchange(hub.addr, &request("HEAD", path, "localhost", &[], "")).await;
        assert_eq!(got.status, head.status, "{path}");
        assert_eq!(
            head.header("content-length"),
            Some(got.body.len().to_string()),
            "{path}: {}",
            head.head
        );
        assert!(head.body.is_empty(), "{path}: HEAD sends no body");
    }
}

#[tokio::test]
async fn a_token_in_the_query_string_is_never_accepted() {
    let token = "operator_root_secret_0123456789abcdef0123456789";
    let hub = start(
        |listener| {
            ServerAdapter::with_listener(listener)
                .expect("adapter")
                .with_root_bearer(token, root_cap_token())
        },
        false,
    )
    .await;
    for path in [
        format!("/v1/devices?token={token}"),
        format!("/v1/devices?access_token={token}"),
        format!("/v1/events?token={token}"),
        format!("/v1/devices?authorization=Bearer%20{token}"),
    ] {
        let reply = get(hub.addr, &path, "localhost").await;
        assert_eq!(reply.status, 401, "{path}: {}", reply.head);
    }
}

fn root_cap_token() -> wrath_core::StreamCapabilityToken {
    use wrath_core::{
        BusAction, Grant, GrantEffect, GrantTarget, PathGlob, PrincipalId, PrincipalKind,
        SchemaPattern, SubscriberClass,
    };
    let bus = EventBus::new("front-door-token");
    let root = PrincipalId::root();
    bus.grants().register_principal(
        root.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    bus.grants()
        .add_grant(Grant::new(
            root.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            root.clone(),
        ))
        .expect("grant");
    bus.grants()
        .mint_stream_token(
            &root,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            3_600,
        )
        .expect("token")
}

#[tokio::test]
async fn oversized_headers_and_targets_get_the_error_envelope() {
    let hub = plain_hub().await;
    let pad = "a".repeat(40 * 1024);
    let big_header = exchange(
        hub.addr,
        &request(
            "GET",
            "/v1/health",
            "localhost",
            &[&format!("X-Pad: {pad}")],
            "",
        ),
    )
    .await;
    assert_eq!(big_header.status, 431, "{}", big_header.head);
    assert!(
        big_header.body.contains("\"code\":\"headers_too_large\""),
        "{}",
        big_header.body
    );

    let long_path = format!("/v1/health?{}", "a".repeat(16 * 1024));
    let long = get(hub.addr, &long_path, "localhost").await;
    assert_eq!(long.status, 414, "{}", long.head);
    assert!(
        long.body.contains("\"code\":\"uri_too_long\""),
        "{}",
        long.body
    );

    let declared = exchange(
        hub.addr,
        "POST /v1/requests HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: 5000000\r\n\r\n{}",
    )
    .await;
    assert_eq!(declared.status, 413, "{}", declared.head);
    assert!(
        declared.body.contains("\"code\":\"payload_too_large\""),
        "{}",
        declared.body
    );
}

#[tokio::test]
async fn a_client_that_never_finishes_its_request_is_closed() {
    let hub = start(
        |listener| {
            ServerAdapter::with_listener(listener)
                .expect("adapter")
                .with_serve_limits(wrath_server::ServeLimits {
                    header_read_timeout: Duration::from_millis(500),
                    ..wrath_server::ServeLimits::default()
                })
        },
        false,
    )
    .await;
    let mut stuck = TcpStream::connect(hub.addr).await.expect("connect");
    stuck
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .expect("write");
    // Others are answered while it hangs.
    let started = Instant::now();
    assert_eq!(get(hub.addr, "/v1/health", "localhost").await.status, 200);
    assert!(started.elapsed() < Duration::from_secs(2));
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(10), stuck.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "the half-sent request was never closed");
}

#[tokio::test]
async fn connections_over_the_limit_get_the_error_envelope() {
    let hub = start(
        |listener| {
            ServerAdapter::with_listener(listener)
                .expect("adapter")
                .with_serve_limits(wrath_server::ServeLimits {
                    max_connections: 4,
                    ..wrath_server::ServeLimits::default()
                })
        },
        false,
    )
    .await;
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut stream = TcpStream::connect(hub.addr).await.expect("connect");
        // A full request on a kept-alive connection, so the hub has certainly accepted it.
        stream
            .write_all(b"GET /v1/hub HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write");
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await.expect("read");
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        held.push(stream);
    }
    let over = get(hub.addr, "/v1/health", "localhost").await;
    assert_eq!(over.status, 503, "{}", over.head);
    assert!(
        over.body.contains("\"code\":\"too_many_connections\""),
        "{}",
        over.body
    );
    // A connection's slot is free by the time the hub closes it, so once one held connection
    // has been closed the next one is answered.
    let mut first = held.remove(0);
    first
        .write_all(b"GET /v1/hub HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut rest = Vec::new();
    first.read_to_end(&mut rest).await.expect("closed");
    let again = get(hub.addr, "/v1/health", "localhost").await;
    assert_eq!(again.status, 200, "{}", again.head);
}

#[tokio::test]
async fn a_client_that_stops_reading_is_dropped() {
    let ui = temp_ui();
    // Large enough to fill every socket buffer between the hub and a client that never reads.
    std::fs::write(ui.0.join("big.bin"), vec![7u8; 24 * 1024 * 1024]).expect("big file");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = ServerAdapter::with_listener(listener)
        .expect("adapter")
        .with_ui(UiAssets::Dir(ui.0.clone()))
        .with_serve_limits(wrath_server::ServeLimits {
            write_stall_timeout: Duration::from_millis(500),
            ..wrath_server::ServeLimits::default()
        });
    let bus = Arc::new(EventBus::new("front-door-stall"));
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor
        .start_root_adapter(Arc::new(server))
        .expect("start");
    assert_eq!(get(addr, "/v1/hub", "localhost").await.status, 200);

    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(4096).expect("small buffer");
    let mut reader = socket.connect(addr).await.expect("connect");
    reader
        .write_all(b"GET /big.bin HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write");
    // The hub reads and hashes the file before sending headers. Start the stall
    // interval only once the response has begun, without consuming any bytes.
    let first = tokio::time::timeout(Duration::from_secs(10), reader.peek(&mut [0]))
        .await
        .expect("response started")
        .expect("peek");
    assert_eq!(first, 1);
    // Never read until well past the stall limit, then drain what was in flight.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut received = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), reader.read_to_end(&mut received))
        .await
        .unwrap_or_else(|_| panic!("connection still open after {} bytes", received.len()));
    assert!(
        received.len() < 24 * 1024 * 1024,
        "the whole file was buffered for a client that never read ({} bytes)",
        received.len()
    );
    drop(supervisor);
}

#[tokio::test]
async fn an_event_stream_nobody_reads_is_dropped_not_buffered() {
    use serde_json::json;
    use wrath_core::{
        BusAction, Event, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
        Schema, SchemaName, SchemaPattern,
    };
    let bus = Arc::new(EventBus::new("front-door-sse"));
    let root = PrincipalId::root();
    let state = SchemaName::parse("unit.state@1").expect("schema");
    bus.schemas()
        .register(Schema::new(state.clone(), json!({})))
        .expect("register schema");
    let path = Path::new("/zone/unit-1").expect("path");
    let thing = bus
        .paths()
        .register(path.clone(), vec![state.clone()], Vec::new())
        .expect("register thing");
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
            .expect("grant");
    }
    let token = bus
        .grants()
        .mint_stream_token(
            &root,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            300,
        )
        .expect("token")
        .encode_bearer()
        .expect("bearer");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = ServerAdapter::with_listener(listener)
        .expect("adapter")
        .with_serve_limits(wrath_server::ServeLimits {
            write_stall_timeout: Duration::from_millis(500),
            ..wrath_server::ServeLimits::default()
        });
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor
        .start_root_adapter(Arc::new(server))
        .expect("start");
    assert_eq!(get(addr, "/v1/hub", "localhost").await.status, 200);

    let routes_before = bus.route_count();
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(4096).expect("small buffer");
    let mut never_reads = socket.connect(addr).await.expect("connect");
    never_reads
        .write_all(
            format!(
                "GET /v1/events?path_glob=/zone/**&include_retained=false HTTP/1.1\r\n\
                 Host: localhost\r\nAuthorization: Bearer {token}\r\n\
                 Accept: text/event-stream\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write");
    while bus.route_count() <= routes_before {
        tokio::task::yield_now().await;
    }

    // Far more than every buffer between the hub and the client can hold.
    let filler = "x".repeat(32 * 1024);
    let flood = async {
        for n in 0..4_000u32 {
            let event = Event::fact(
                thing,
                path.clone(),
                state.clone(),
                json!({ "n": n, "filler": filler }),
                root.clone(),
                Origin::Adapter,
            );
            let _ = bus.emit(event);
            if bus.route_count() <= routes_before {
                return true;
            }
            tokio::task::yield_now().await;
        }
        false
    };
    let mut dropped = flood.await;
    // The flood may end before the stall limit passes; the stream must still go.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !dropped && Instant::now() < deadline {
        dropped = bus.route_count() <= routes_before;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        dropped,
        "the event stream of a client that never reads was kept"
    );
    drop(never_reads);
    supervisor.shutdown_all();
}
