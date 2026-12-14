//! Simulated end-to-end tests: a real `wrath-core` bus, the real adapter, and a fake UniFi OS
//! console on loopback.
//!
//! The fake console is a real TCP listener that answers the two JSON resources over HTTP/1.1
//! and upgrades the Protect updates socket to a real WebSocket, then pushes real binary update
//! packets. Nothing leaves loopback, the adapter's own transport (including its credential
//! header, its egress policy and its socket framing) is what talks to it, and no wall-clock
//! value affects an assertion — every wait is a bounded timeout on an observed event.
//!
//! Cleartext is used only because the console here is a loopback address; the adapter refuses
//! cleartext to anything else, and the TLS paths are exercised by the transport's own
//! configuration tests.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

use wrath_adapter_sdk::TestHarness;
use wrath_adapter_unifi::packet::{encode_update_packet, ActionFrame, PayloadFrame};
use wrath_adapter_unifi::schemas::{
    availability, camera_status, detection, doorbell_ring, motion, presence,
};
use wrath_adapter_unifi::{UnifiAdapter, UnifiAdapterConfig, UnifiAuthKind, UnifiCredential};

const CLIENT_MAC: &str = "aa:bb:cc:dd:ee:ff";
const CAMERA_ID: &str = "camera-1";
const CAMERA_PATH: &str = "/unifi/cameras/front-door";
const PERSON_PATH: &str = "/unifi/presence/ada";
const CONSOLE_PATH: &str = "/unifi/console";
const SECRET: &str = "e2e-console-token";

/// What the fake console answers with and pushes.
struct ConsoleFixture {
    clients: Vec<u8>,
    bootstrap: Vec<u8>,
    packets: Vec<Vec<u8>>,
}

impl ConsoleFixture {
    fn build() -> Self {
        let clients = json!({
            "meta": { "rc": "ok" },
            "data": [{ "mac": CLIENT_MAC, "hostname": "phone", "is_wired": false }]
        })
        .to_string()
        .into_bytes();

        let bootstrap = json!({
            "lastUpdateId": "cursor-1",
            "cameras": [{ "id": CAMERA_ID, "name": "Front Door", "state": 1 }]
        })
        .to_string()
        .into_bytes();

        let motion_packet = encode_update_packet(
            &ActionFrame::new("update", CAMERA_ID, "camera").with_new_update_id("cursor-2"),
            &PayloadFrame::Json(json!({ "isMotionDetected": true })),
        )
        .expect("encodes");
        let ring_packet = encode_update_packet(
            &ActionFrame::new("update", CAMERA_ID, "camera").with_new_update_id("cursor-3"),
            &PayloadFrame::Json(json!({ "lastRing": 1_700_000_000_000i64 })),
        )
        .expect("encodes");
        let detection_packet = encode_update_packet(
            &ActionFrame::new("add", "event-1", "event").with_new_update_id("cursor-4"),
            &PayloadFrame::Json(json!({
                "id": "event-1",
                "type": "smartDetectZone",
                "camera": CAMERA_ID,
                "start": 1_700_000_000_000i64,
                "score": 0.75,
                "smartDetectTypes": ["person"]
            })),
        )
        .expect("encodes");

        Self {
            clients,
            bootstrap,
            packets: vec![motion_packet, ring_packet, detection_packet],
        }
    }
}

struct MockConsole {
    addr: SocketAddr,
    task: JoinHandle<()>,
    credential_seen: Arc<AtomicBool>,
    updates_seen: Arc<AtomicBool>,
}

impl MockConsole {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fake console binds");
        let addr = listener.local_addr().expect("fake console address");
        let fixture = Arc::new(ConsoleFixture::build());
        let credential_seen = Arc::new(AtomicBool::new(false));
        let updates_seen = Arc::new(AtomicBool::new(false));

        let loop_fixture = Arc::clone(&fixture);
        let loop_credential = Arc::clone(&credential_seen);
        let loop_updates = Arc::clone(&updates_seen);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let fixture = Arc::clone(&loop_fixture);
                let credential = Arc::clone(&loop_credential);
                let updates = Arc::clone(&loop_updates);
                tokio::spawn(async move {
                    handle_connection(stream, fixture, credential, updates).await;
                });
            }
        });

        Self {
            addr,
            task,
            credential_seen,
            updates_seen,
        }
    }

    fn saw_credential(&self) -> bool {
        self.credential_seen.load(Ordering::SeqCst)
    }

    fn saw_updates_socket(&self) -> bool {
        self.updates_seen.load(Ordering::SeqCst)
    }
}

impl Drop for MockConsole {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_connection(
    stream: TcpStream,
    fixture: Arc<ConsoleFixture>,
    credential_seen: Arc<AtomicBool>,
    updates_seen: Arc<AtomicBool>,
) {
    // The request line is inspected with `peek`, which leaves the bytes in the socket: the
    // WebSocket upgrade below has to read the handshake itself.
    let mut probe = vec![0u8; 1_024];
    let seen = loop {
        match stream.peek(&mut probe).await {
            Ok(0) => return,
            Ok(count) => {
                let complete = probe[..count].windows(2).any(|pair| pair == b"\r\n");
                if complete || count == probe.len() {
                    break count;
                }
            }
            Err(_) => return,
        }
    };
    let head = String::from_utf8_lossy(&probe[..seen]).to_string();
    if head.to_ascii_lowercase().contains("x-api-key:") && head.contains(SECRET) {
        credential_seen.store(true, Ordering::SeqCst);
    }

    if head.starts_with("GET /proxy/protect/ws/updates") {
        updates_seen.store(true, Ordering::SeqCst);
        let Ok(socket) = tokio_tungstenite::accept_async(stream).await else {
            return;
        };
        let (mut sink, mut source) = socket.split();
        for packet in &fixture.packets {
            if sink
                .send(Message::Binary(packet.clone().into()))
                .await
                .is_err()
            {
                return;
            }
        }
        // Hold the socket open until the adapter closes it.
        while let Some(Ok(_)) = source.next().await {}
        return;
    }

    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await.is_err() {
        return;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(_) => {
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            Err(_) => return,
        }
    }

    let stream = reader.into_inner();
    let body = if path.starts_with("/proxy/protect/api/bootstrap") {
        fixture.bootstrap.clone()
    } else if path.contains("/stat/sta") {
        fixture.clients.clone()
    } else {
        b"{}".to_vec()
    };
    let response_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut stream = stream;
    if stream.write_all(response_head.as_bytes()).await.is_err() {
        return;
    }
    if stream.write_all(&body).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

fn config(console: &MockConsole) -> UnifiAdapterConfig {
    UnifiAdapterConfig::new()
        .with_console("127.0.0.1", console.addr.port())
        .with_cleartext_loopback(true)
        .with_allowed_cidrs(["127.0.0.0/8"])
        .with_tracked_client(CLIENT_MAC, "ada")
        .with_hysteresis(Duration::ZERO, Duration::from_secs(600))
        .with_intervals(Duration::from_millis(200), Duration::from_secs(5))
        .with_budgets(Duration::from_secs(2), Duration::from_secs(2), 1 << 20)
}

fn credential() -> UnifiCredential {
    UnifiCredential::from_token("secret://unifi/api-key", UnifiAuthKind::ApiKey, SECRET)
}

async fn boot() -> (TestHarness, UnifiAdapter, MockConsole) {
    let console = MockConsole::start().await;
    let adapter = UnifiAdapter::build(config(&console), credential()).expect("adapter builds");
    let harness = TestHarness::new();
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter
        .wait_ready()
        .await
        .expect("the fake console is reachable");
    (harness, adapter, console)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_simulated_console_publishes_availability_presence_and_camera_facts() {
    let (harness, _adapter, console) = boot().await;

    let availability_fact = harness
        .next_fact_matching(CONSOLE_PATH, availability(), Duration::from_secs(5))
        .await
        .expect("an availability fact");
    assert_eq!(availability_fact.path.as_str(), CONSOLE_PATH);
    assert_eq!(availability_fact.payload["status"], json!("up"));

    let presence_fact = harness
        .next_fact_matching(PERSON_PATH, presence(), Duration::from_secs(5))
        .await
        .expect("a presence fact");
    assert_eq!(presence_fact.path.as_str(), PERSON_PATH);
    assert_eq!(presence_fact.payload["state"], json!("home"));
    assert_eq!(presence_fact.payload["sources"][0]["kind"], json!("wifi"));
    assert_eq!(
        presence_fact.payload["sources"][0]["source_id"],
        json!(format!("unifi:{CLIENT_MAC}"))
    );

    let status_fact = harness
        .next_fact_matching(CAMERA_PATH, camera_status(), Duration::from_secs(5))
        .await
        .expect("a camera status fact");
    assert_eq!(status_fact.path.as_str(), CAMERA_PATH);
    assert_eq!(status_fact.payload["online"], json!(true));

    let motion_fact = harness
        .next_fact_matching(CAMERA_PATH, motion(), Duration::from_secs(5))
        .await
        .expect("a motion fact");
    assert_eq!(motion_fact.payload["detected"], json!(true));

    let ring_fact = harness
        .next_fact_matching(CAMERA_PATH, doorbell_ring(), Duration::from_secs(5))
        .await
        .expect("a doorbell fact");
    assert!(ring_fact.payload["ring_id"].is_string());
    assert!(ring_fact.payload["pressed_at"].is_string());

    let detection_fact = harness
        .next_fact_matching(CAMERA_PATH, detection(), Duration::from_secs(5))
        .await
        .expect("a detection fact");
    assert_eq!(detection_fact.payload["kind"], json!("person"));
    assert_eq!(detection_fact.payload["confidence"], json!(0.75));

    assert!(
        console.saw_credential(),
        "the console saw the credential header the adapter built from its secret:// handle"
    );
    assert!(
        console.saw_updates_socket(),
        "the adapter opened the Protect updates socket"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_console_is_reported_down_and_never_publishes_presence() {
    // Bind and immediately drop, so the port is almost certainly closed.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("address");
    drop(listener);

    let config = UnifiAdapterConfig::new()
        .with_console("127.0.0.1", addr.port())
        .with_cleartext_loopback(true)
        .with_allowed_cidrs(["127.0.0.0/8"])
        .with_tracked_client(CLIENT_MAC, "ada")
        .with_hysteresis(Duration::ZERO, Duration::from_secs(600))
        .with_intervals(Duration::from_millis(100), Duration::from_millis(500))
        .with_budgets(
            Duration::from_millis(500),
            Duration::from_millis(500),
            1 << 20,
        );

    let adapter = UnifiAdapter::build(config, credential()).expect("adapter builds");
    let harness = TestHarness::new();
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready even with no console");

    let availability_fact = harness
        .next_fact_matching(CONSOLE_PATH, availability(), Duration::from_secs(5))
        .await
        .expect("a down availability fact");
    assert_eq!(availability_fact.payload["status"], json!("down"));

    // Nothing about a person may be invented from a console that never answered.
    let presence_fact = harness
        .next_fact_matching(PERSON_PATH, presence(), Duration::from_millis(500))
        .await;
    assert!(
        presence_fact.is_err(),
        "no presence may be published while the console is down"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_after_startup_times_out_does_not_stop_polling() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = UnifiAdapterConfig::new()
        .with_console("127.0.0.1", listener.local_addr().unwrap().port())
        .with_cleartext_loopback(true)
        .with_protect(false)
        .with_intervals(Duration::from_millis(50), Duration::from_millis(100));
    let adapter = UnifiAdapter::build(config, credential()).unwrap();
    let harness = TestHarness::new();
    // Hold the response until the bounded startup wait has returned.
    harness.mount_app(adapter.app()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        for (status, body) in [("401 Unauthorized", ""), ("200 OK", r#"{"data":[]}"#)] {
            let mut socket = BufReader::new(listener.accept().await.unwrap().0);
            let mut headers = String::new();
            while socket.read_line(&mut headers).await.unwrap() > 0 && !headers.ends_with("\r\n\r\n") {}
            assert!(headers.starts_with("GET /proxy/network/api/s/default/stat/sta "));
            let reply = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            socket.write_all(reply.as_bytes()).await.unwrap();
        }
    }).await.unwrap();
    let up = harness.next_fact_matching(CONSOLE_PATH, availability(), Duration::from_secs(5)).await.unwrap();
    assert_eq!(up.payload["status"], "up");
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_console_address_is_refused_before_any_connection() {
    let config = UnifiAdapterConfig::new().with_console("203.0.113.9", 443);
    assert!(
        UnifiAdapter::build(config, credential()).is_err(),
        "a console outside the LAN must be refused"
    );
}
