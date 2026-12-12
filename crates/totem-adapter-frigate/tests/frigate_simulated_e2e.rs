//! Simulated end-to-end tests: a real `totem-core` bus, the real adapter, and fake Frigate and
//! Reolink sources on loopback.
//!
//! The fake sources are real TCP listeners that answer the documented endpoints over HTTP/1.1.
//! Nothing leaves loopback, the adapter's own transport (including its credential header, its
//! egress policy and its framing) is what talks to them, and no wall-clock value affects an
//! assertion — every wait is a bounded timeout on an observed event.
//!
//! Cleartext is used because the sources here are loopback addresses; the adapter refuses a
//! host that is not local at all, which the last test asserts.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use totem_adapter_frigate::schemas::{
    availability, camera_snapshot, detection, doorbell_ring, motion,
};
use totem_adapter_frigate::{DeviceCredential, FrigateAdapter, FrigateAdapterConfig};
use totem_adapter_sdk::{TestHarness, totem_core::Adapter};

const FRIGATE_SOURCE_PATH: &str = "/frigate/source";
const FRIGATE_CAMERA_PATH: &str = "/frigate/cameras/front-door";
const REOLINK_SOURCE_PATH: &str = "/reolink/source";
const REOLINK_CAMERA_PATH: &str = "/reolink/cameras/front-door";
const BEARER_TOKEN: &str = "e2e-frigate-token";
const REOLINK_TOKEN: &str = "ee060fc1cccd5a5";
const WAIT: Duration = Duration::from_secs(15);

/// Which device family a fake source pretends to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Frigate,
    Reolink,
}

/// A fake source on loopback.
struct MockSource {
    addr: SocketAddr,
    task: JoinHandle<()>,
    authorization_seen: Arc<AtomicBool>,
    token_seen: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
}

impl MockSource {
    async fn start(kind: Kind) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fake source binds");
        let addr = listener.local_addr().expect("fake source address");
        let authorization_seen = Arc::new(AtomicBool::new(false));
        let token_seen = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));

        let loop_authorization = Arc::clone(&authorization_seen);
        let loop_token = Arc::clone(&token_seen);
        let loop_requests = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let authorization = Arc::clone(&loop_authorization);
                let token = Arc::clone(&loop_token);
                let requests = Arc::clone(&loop_requests);
                tokio::spawn(async move {
                    handle_connection(stream, kind, authorization, token, requests).await;
                });
            }
        });

        Self {
            addr,
            task,
            authorization_seen,
            token_seen,
            requests,
        }
    }

    fn saw_authorization(&self) -> bool {
        self.authorization_seen.load(Ordering::SeqCst)
    }

    fn saw_token(&self) -> bool {
        self.token_seen.load(Ordering::SeqCst)
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for MockSource {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn content_length(head: &str) -> usize {
    head.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

fn frigate_body(target: &str) -> Vec<u8> {
    if target.starts_with("/api/config") {
        json!({
            "cameras": {
                "front_door": {
                    "friendly_name": "Front Door",
                    "enabled": true,
                    "detect": { "width": 1280, "height": 720 }
                }
            },
            "mqtt": { "enabled": true }
        })
        .to_string()
        .into_bytes()
    } else if target.starts_with("/api/stats") {
        json!({
            "cameras": {
                "front_door": { "camera_fps": 5.0, "detection_fps": 5.0 }
            }
        })
        .to_string()
        .into_bytes()
    } else if target.starts_with("/api/events") {
        json!([{
            "id": "1700000000.0-abc",
            "camera": "front_door",
            "label": "person",
            "score": 0.82,
            "top_score": 0.95,
            "box": [128, 72, 640, 360],
            "current_zones": ["driveway"],
            "start_time": 1_700_000_000.0,
            "false_positive": false,
            "has_snapshot": true,
            "sub_label": ["John Smith", 0.79],
            "recognized_license_plate": "ABC12345"
        }])
        .to_string()
        .into_bytes()
    } else {
        b"{}".to_vec()
    }
}

fn reolink_body(target: &str) -> Vec<u8> {
    if target.contains("cmd=Login") {
        json!([{
            "cmd": "Login",
            "code": 0,
            "value": { "Token": { "name": REOLINK_TOKEN, "leaseTime": 3600 } }
        }])
        .to_string()
        .into_bytes()
    } else {
        json!([
            {
                "cmd": "GetDevInfo",
                "code": 0,
                "value": { "DevInfo": {
                    "name": "Front door",
                    "model": "RLC-810A",
                    "firmVer": "v3.0.0.177",
                    "channelNum": 1,
                    "exactType": "CAM"
                } }
            },
            {
                "cmd": "GetEvents",
                "code": 0,
                "value": {
                    "channel": 0,
                    "md": { "alarm_state": 1, "support": 1 },
                    "visitor": { "alarm_state": 1, "support": 1 },
                    "ai": {
                        "people": { "alarm_state": 1, "support": 1 },
                        "vehicle": { "alarm_state": 0, "support": 1 },
                        "face": { "alarm_state": 1, "support": 1 }
                    }
                }
            },
            { "cmd": "GetMdState", "code": 0, "value": { "state": 1 } },
            { "cmd": "GetAiState", "code": 0, "value": { "channel": 0 } }
        ])
        .to_string()
        .into_bytes()
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    kind: Kind,
    authorization_seen: Arc<AtomicBool>,
    token_seen: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4_096];

    let head_end = loop {
        if let Some(position) = find_subsequence(&buffer, b"\r\n\r\n") {
            break position;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
        }
        if buffer.len() > 64 * 1024 {
            return;
        }
    };

    let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
    let wanted = content_length(&head);
    let body_start = head_end + 4;
    while buffer.len() < body_start + wanted {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
        }
    }

    requests.fetch_add(1, Ordering::SeqCst);
    if head.to_ascii_lowercase().contains("authorization: bearer ") {
        authorization_seen.store(true, Ordering::SeqCst);
    }

    let target = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    if target.contains("token=") {
        token_seen.store(true, Ordering::SeqCst);
    }

    let body = match kind {
        Kind::Frigate => frigate_body(&target),
        Kind::Reolink => reolink_body(&target),
    };
    let response_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if stream.write_all(response_head.as_bytes()).await.is_err() {
        return;
    }
    if stream.write_all(&body).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

fn frigate_config(source: &MockSource) -> FrigateAdapterConfig {
    FrigateAdapterConfig::new()
        .with_frigate("127.0.0.1", source.addr.port())
        .with_allowed_cidrs(["127.0.0.0/8"])
        .with_intervals(Duration::from_millis(50), Duration::from_secs(5))
        .with_budgets(Duration::from_secs(2), Duration::from_secs(2), 1 << 20)
        .with_lookback(Duration::from_secs(3_600))
}

fn reolink_config(source: &MockSource) -> FrigateAdapterConfig {
    FrigateAdapterConfig::new()
        .with_owned_prefix("/reolink")
        .with_name("reolink")
        // `with_reolink` selects the device's own cleartext port; a simulated source needs the
        // loopback port the fake listener bound instead.
        .with_reolink("127.0.0.1", 0)
        .with_host("127.0.0.1", source.addr.port())
        .with_allowed_cidrs(["127.0.0.0/8"])
        .with_intervals(Duration::from_millis(50), Duration::from_secs(5))
        .with_budgets(Duration::from_secs(2), Duration::from_secs(2), 1 << 20)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_simulated_frigate_publishes_availability_snapshot_detection_and_motion() {
    let source = MockSource::start(Kind::Frigate).await;
    let adapter = FrigateAdapter::build(
        frigate_config(&source),
        DeviceCredential::direct_bearer(BEARER_TOKEN),
    )
    .expect("adapter builds");
    let harness = TestHarness::new();
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter.wait_ready().await.expect("the source is reachable");

    let availability_fact = harness
        .next_fact_matching(FRIGATE_SOURCE_PATH, availability(), WAIT)
        .await
        .expect("an availability fact");
    assert_eq!(availability_fact.payload["status"], json!("up"));

    let snapshot_fact = harness
        .next_fact_matching(FRIGATE_CAMERA_PATH, camera_snapshot(), WAIT)
        .await
        .expect("a snapshot fact");
    assert_eq!(snapshot_fact.payload["path"], json!("/api/front_door/latest.jpg"));
    assert_eq!(snapshot_fact.payload["kind"], json!("jpeg"));
    assert_eq!(snapshot_fact.payload["requires_auth"], json!(true));
    assert!(
        snapshot_fact.payload.get("query").is_none(),
        "a Frigate snapshot needs no query pair"
    );
    assert!(
        !snapshot_fact.payload.to_string().contains(BEARER_TOKEN),
        "a snapshot location is never a credential"
    );

    let detection_fact = harness
        .next_fact_matching(FRIGATE_CAMERA_PATH, detection(), WAIT)
        .await
        .expect("a detection fact");
    assert_eq!(detection_fact.payload["kind"], json!("person"));
    assert_eq!(detection_fact.payload["confidence"], json!(0.82));
    assert_eq!(detection_fact.payload["zone"], json!("driveway"));
    assert_eq!(detection_fact.payload["bbox"]["x"], json!(0.1));
    assert_eq!(detection_fact.payload["bbox"]["width"], json!(0.4));
    let rendered = detection_fact.payload.to_string();
    assert!(!rendered.contains("John Smith"));
    assert!(!rendered.contains("ABC12345"));

    // The MQTT seam feeds the same paths a poll does.
    adapter
        .ingest_mqtt("frigate/front_door/motion", "ON")
        .expect("mqtt accepted");
    let motion_fact = harness
        .next_fact_matching(FRIGATE_CAMERA_PATH, motion(), WAIT)
        .await
        .expect("a motion fact");
    assert_eq!(motion_fact.payload["detected"], json!(true));

    assert!(
        source.saw_authorization(),
        "the source saw the bearer header the adapter built from its credential"
    );
    assert!(source.request_count() >= 3);
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_simulated_reolink_publishes_motion_a_ring_a_detection_and_a_snapshot() {
    let source = MockSource::start(Kind::Reolink).await;
    let adapter = FrigateAdapter::build(
        reolink_config(&source),
        DeviceCredential::direct_user_password("admin", "e2e-password"),
    )
    .expect("adapter builds");
    let harness = TestHarness::new();
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready");
    adapter.wait_ready().await.expect("the source is reachable");

    let availability_fact = harness
        .next_fact_matching(REOLINK_SOURCE_PATH, availability(), WAIT)
        .await
        .expect("an availability fact");
    assert_eq!(availability_fact.payload["status"], json!("up"));

    let motion_fact = harness
        .next_fact_matching(REOLINK_CAMERA_PATH, motion(), WAIT)
        .await
        .expect("a motion fact");
    assert_eq!(motion_fact.payload["detected"], json!(true));

    let ring_fact = harness
        .next_fact_matching(REOLINK_CAMERA_PATH, doorbell_ring(), WAIT)
        .await
        .expect("a doorbell fact");
    assert!(ring_fact.payload["ring_id"].is_string());
    assert!(ring_fact.payload["pressed_at"].is_string());

    let detection_fact = harness
        .next_fact_matching(REOLINK_CAMERA_PATH, detection(), WAIT)
        .await
        .expect("a detection fact");
    assert_eq!(detection_fact.payload["kind"], json!("person"));
    assert_eq!(
        detection_fact.payload["confidence"],
        json!(0.0),
        "a Reolink AI alarm carries no score, which is documented as 0.0"
    );
    assert!(
        detection_fact.payload["bbox"].is_null(),
        "a Reolink AI alarm carries no box"
    );
    assert!(detection_fact.payload["zone"].is_null());

    let snapshot_fact = harness
        .next_fact_matching(REOLINK_CAMERA_PATH, camera_snapshot(), WAIT)
        .await
        .expect("a snapshot fact");
    assert_eq!(snapshot_fact.payload["path"], json!("/cgi-bin/api.cgi"));
    assert_eq!(
        snapshot_fact.payload["query"],
        json!(["cmd=Snap", "channel=0"])
    );
    assert_eq!(snapshot_fact.payload["requires_auth"], json!(true));
    assert!(
        !snapshot_fact.payload.to_string().contains(REOLINK_TOKEN),
        "a snapshot location never carries the session token"
    );

    assert!(
        source.saw_token(),
        "the device saw the session token the adapter minted by logging in"
    );
    // The simulated button and AI alarm are still active. The next snapshot
    // follows both decisions in the same poll, so it is a delivery barrier.
    let app = adapter.app();
    let principal = &app.manifest().principal;
    assert!(harness.supervisor().stop_adapter(principal));
    harness.supervisor().retire_owned_things(principal).unwrap();
    harness.drain_events();
    harness.mount_app(app).await.unwrap();
    harness.next_fact_matching(REOLINK_CAMERA_PATH, camera_snapshot(), WAIT).await.unwrap();
    for schema in [doorbell_ring(), detection()] {
        assert!(harness.next_fact_matching(REOLINK_CAMERA_PATH, schema, Duration::ZERO).await.is_err());
    }
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_source_is_reported_down_and_never_publishes_a_camera_fact() {
    // Bind and immediately drop, so the port is almost certainly closed.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("address");
    drop(listener);

    let config = FrigateAdapterConfig::new()
        .with_frigate("127.0.0.1", addr.port())
        .with_allowed_cidrs(["127.0.0.0/8"])
        .with_intervals(Duration::from_millis(50), Duration::from_millis(500))
        .with_budgets(
            Duration::from_millis(500),
            Duration::from_millis(500),
            1 << 20,
        );

    let adapter =
        FrigateAdapter::build(config, DeviceCredential::none()).expect("adapter builds");
    let harness = TestHarness::new();
    harness
        .mount_app(adapter.app())
        .await
        .expect("adapter becomes ready even with no source");

    let availability_fact = harness
        .next_fact_matching(FRIGATE_SOURCE_PATH, availability(), WAIT)
        .await
        .expect("a down availability fact");
    assert_eq!(availability_fact.payload["status"], json!("down"));

    let detection_fact = harness
        .next_fact_matching(FRIGATE_CAMERA_PATH, detection(), Duration::from_millis(500))
        .await;
    assert!(
        detection_fact.is_err(),
        "no detection may be published while the source is down"
    );
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_outside_the_lan_is_refused_before_any_connection() {
    let config = FrigateAdapterConfig::new().with_frigate("203.0.113.9", 5000);
    assert!(
        FrigateAdapter::build(config, DeviceCredential::none()).is_err(),
        "a source outside the LAN must be refused"
    );

    let named = FrigateAdapterConfig::new().with_frigate("frigate.example.com", 5000);
    assert!(
        FrigateAdapter::build(named, DeviceCredential::none()).is_err(),
        "a name that is not link-local must be refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_of_the_wrong_kind_never_reaches_a_device() {
    let source = MockSource::start(Kind::Reolink).await;
    let wrong = DeviceCredential::direct_bearer("not-a-pair");
    assert!(
        FrigateAdapter::build(reolink_config(&source), wrong).is_err(),
        "a Reolink source needs a username and password"
    );
    assert_eq!(source.request_count(), 0);
}

/// Whether a device is listed at `path` on the harness's hub.
fn listed(harness: &TestHarness, path: &str) -> bool {
    let path = totem_adapter_sdk::totem_core::Path::new(path).expect("a path");
    harness.bus().paths().resolve(&path).is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entered_recorder_is_listed_at_once_before_it_answers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("address");
    drop(listener);
    // The first poll waits a minute, so nothing has been tried yet when the hub looks.
    let config = FrigateAdapterConfig::new()
        .with_frigate("127.0.0.1", addr.port())
        .with_allowed_cidrs(["127.0.0.0/8"])
        .with_intervals(Duration::from_secs(60), Duration::from_secs(60));
    let adapter = FrigateAdapter::build(config, DeviceCredential::none()).expect("adapter builds");
    let harness = TestHarness::new();
    harness.mount_app(adapter.app()).await.expect("adapter becomes ready");
    adapter.wait_ready().await.expect("ready without an answer");
    assert!(listed(&harness, FRIGATE_SOURCE_PATH), "the recorder entered is listed before it answers");
    harness.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_that_answers_as_another_type_says_so_in_its_status() {
    // Something answers at the address, but not as a Frigate recorder: a web page.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 2048];
            let _ = stream.read(&mut buffer).await;
            let body = "<html>router</html>";
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    let config = FrigateAdapterConfig::new()
        .with_frigate("127.0.0.1", addr.port())
        .with_allowed_cidrs(["127.0.0.0/8"])
        .with_intervals(Duration::from_millis(50), Duration::from_secs(5))
        .with_budgets(Duration::from_secs(2), Duration::from_secs(2), 1 << 20);
    let adapter = FrigateAdapter::build(config, DeviceCredential::none()).expect("adapter builds");
    let harness = TestHarness::new();
    harness.mount_app(adapter.app()).await.expect("adapter becomes ready");

    let health = harness
        .next_fact_matching(
            "/frigate/connection",
            totem_adapter_sdk::totem_core::SchemaName::adapter_health(),
            WAIT,
        )
        .await
        .expect("a status after the first answer");
    assert_eq!(health.payload["status"], json!("degraded"), "{}", health.payload);
    assert_eq!(
        health.payload["reason"],
        json!("It answered, but not as a Frigate recorder: check its type in the integration's settings")
    );
    server.abort();
    harness.shutdown();
}
