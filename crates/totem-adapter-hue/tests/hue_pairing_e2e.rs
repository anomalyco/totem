//! End-to-end tests for the Hue link-button pairing flow in `totem-adapter-hue`.
//!
//! An in-process `axum` mock bridge plays the part of a real Hue bridge: it rejects
//! `POST /api` with the documented `type: 101` "link button not pressed" error until the
//! configured press count is reached, records every pairing payload, and then serves the
//! CLIP v2 resource endpoints so the paired credentials can be exercised end to end.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as AxumSseEvent, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use totem_adapter_hue::{
    pair_hue_bridge, pair_hue_bridge_with_shutdown, HueAdapter, HuePairingConfig,
    DEFAULT_PAIRING_DEVICETYPE, HUE_APP_KEY_HEADER, HUE_ERR_LINK_BUTTON_NOT_PRESSED,
};
use totem_adapter_sdk::{SdkError, TestHarness};
use totem_core::Path;

const PAIRED_APP_KEY: &str = "paired-app-key-12345";
const PAIRED_CLIENT_KEY: &str = "0123456789ABCDEF0123456789ABCDEF";
const LIGHT_DESK_ID: &str = "00000000-0000-4000-8000-000000000301";

/// Marker a failing mock bridge puts in its response body; pairing errors must never echo it.
const BRIDGE_ERROR_BODY_MARKER: &str = "bridge-internal-detail-do-not-leak";

/// How the mock bridge answers `POST /api`.
#[derive(Debug, Clone, Copy)]
enum PairingMode {
    /// Rejects with `type: 101` for the first `n` attempts, then succeeds with both keys.
    PressAfter(usize),
    /// Never accepts pairing; always reports "link button not pressed".
    AlwaysNotPressed,
    /// Fails immediately with the given Hue error type.
    Fatal(u32),
    /// Succeeds on the first attempt without returning a `clientkey`.
    SuccessWithoutClientKey,
    /// Replies with a non-2xx status whose body must not reach the caller's error.
    HttpFailure(u16),
    /// Reports success without a usable `username`.
    EmptyUsername,
}

#[derive(Clone)]
struct MockHueBridge {
    mode: PairingMode,
    pairing_requests: Arc<Mutex<Vec<Value>>>,
    attempted: Arc<Notify>,
}

impl MockHueBridge {
    fn new(mode: PairingMode) -> Self {
        Self {
            mode,
            pairing_requests: Arc::new(Mutex::new(Vec::new())),
            attempted: Arc::new(Notify::new()),
        }
    }

    fn take_pairing_requests(&self) -> Vec<Value> {
        std::mem::take(&mut *self.pairing_requests.lock())
    }

    fn pairing_request_count(&self) -> usize {
        self.pairing_requests.lock().len()
    }
}

fn link_button_not_pressed() -> Json<Value> {
    Json(json!([{
        "error": {
            "type": HUE_ERR_LINK_BUTTON_NOT_PRESSED,
            "address": "",
            "description": "link button not pressed"
        }
    }]))
}

fn authenticated(headers: &HeaderMap) -> bool {
    headers
        .get(HUE_APP_KEY_HEADER)
        .and_then(|value| value.to_str().ok())
        == Some(PAIRED_APP_KEY)
}

async fn handle_pair(
    State(bridge): State<MockHueBridge>,
    Json(body): Json<Value>,
) -> axum::response::Response {
    let attempt = {
        let mut requests = bridge.pairing_requests.lock();
        requests.push(body);
        requests.len()
    };
    bridge.attempted.notify_one();
    match bridge.mode {
        PairingMode::AlwaysNotPressed => link_button_not_pressed().into_response(),
        PairingMode::PressAfter(presses) if attempt <= presses => {
            link_button_not_pressed().into_response()
        }
        PairingMode::Fatal(error_type) => Json(json!([{
            "error": {
                "type": error_type,
                "address": "/api",
                "description": "bridge refused pairing"
            }
        }]))
        .into_response(),
        PairingMode::HttpFailure(status) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(json!({ "detail": BRIDGE_ERROR_BODY_MARKER })),
        )
            .into_response(),
        PairingMode::EmptyUsername => {
            Json(json!([{ "success": { "username": "   " } }])).into_response()
        }
        PairingMode::SuccessWithoutClientKey => {
            Json(json!([{ "success": { "username": PAIRED_APP_KEY } }])).into_response()
        }
        PairingMode::PressAfter(_) => Json(json!([{
            "success": {
                "username": PAIRED_APP_KEY,
                "clientkey": PAIRED_CLIENT_KEY
            }
        }]))
        .into_response(),
    }
}

async fn start_mock_bridge(mode: PairingMode) -> (String, MockHueBridge) {
    let bridge = MockHueBridge::new(mode);

    let router = Router::new()
        .route("/api", post(handle_pair))
        .route(
            "/clip/v2/resource/device",
            get(|headers: HeaderMap| async move {
                if !authenticated(&headers) {
                    return StatusCode::FORBIDDEN.into_response();
                }
                Json(json!({ "errors": [], "data": [] })).into_response()
            }),
        )
        .route(
            "/clip/v2/resource/room",
            get(|headers: HeaderMap| async move {
                if !authenticated(&headers) {
                    return StatusCode::FORBIDDEN.into_response();
                }
                Json(json!({ "errors": [], "data": [] })).into_response()
            }),
        )
        .route(
            "/clip/v2/resource/light",
            get(|headers: HeaderMap| async move {
                if !authenticated(&headers) {
                    return StatusCode::FORBIDDEN.into_response();
                }
                Json(json!({
                    "errors": [],
                    "data": [{
                        "id": LIGHT_DESK_ID,
                        "metadata": { "name": "Desk Lamp" },
                        "on": { "on": true },
                        "dimming": { "brightness": 50.0 }
                    }]
                }))
                .into_response()
            }),
        )
        .route(
            "/eventstream/clip/v2",
            get(|headers: HeaderMap| async move {
                if !authenticated(&headers) {
                    return StatusCode::FORBIDDEN.into_response();
                }
                let pending = stream::pending::<Result<AxumSseEvent, Infallible>>();
                Sse::new(pending)
                    .keep_alive(KeepAlive::default())
                    .into_response()
            }),
        )
        .with_state(bridge.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (format!("http://{addr}"), bridge)
}

#[tokio::test]
async fn pairing_polls_through_link_button_errors_then_builds_a_working_adapter() {
    let (base_url, bridge) = start_mock_bridge(PairingMode::PressAfter(2)).await;

    let credentials = pair_hue_bridge(
        HuePairingConfig::new(base_url.clone())
            .with_poll_interval(Duration::from_millis(10))
            .with_timeout(Duration::from_secs(5)),
    )
    .await
    .expect("pairing should succeed after two link-button rejections");

    let requests = bridge.take_pairing_requests();
    assert_eq!(requests.len(), 3, "expected three POST /api attempts");
    for body in &requests {
        assert_eq!(body["devicetype"], json!(DEFAULT_PAIRING_DEVICETYPE));
        assert_eq!(body["generateclientkey"], json!(true));
    }

    assert_eq!(credentials.application_key(), PAIRED_APP_KEY);
    assert_eq!(credentials.client_key(), Some(PAIRED_CLIENT_KEY));

    let rendered = format!("{credentials:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(rendered.contains("client_key_present: true"));
    assert!(!rendered.contains(PAIRED_APP_KEY));
    assert!(!rendered.contains(PAIRED_CLIENT_KEY));

    // The paired credentials must build an Adapter that authenticates and discovers Things.
    let harness = TestHarness::new();
    let hue = HueAdapter::build(credentials.into_adapter_config(base_url))
        .expect("paired credentials should build a Hue adapter");
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();

    let light = harness
        .bus()
        .paths()
        .resolve(&Path::new("/hue/lights/desk-lamp").unwrap());
    assert!(
        light.is_some(),
        "paired adapter should mount the discovered light"
    );

    harness.shutdown();
}

#[tokio::test]
async fn pairing_times_out_when_the_link_button_is_never_pressed() {
    let (base_url, _bridge) = start_mock_bridge(PairingMode::AlwaysNotPressed).await;

    let err = tokio::time::timeout(
        Duration::from_secs(3),
        pair_hue_bridge(
            HuePairingConfig::new(base_url)
                .with_poll_interval(Duration::from_millis(20))
                .with_timeout(Duration::from_millis(250)),
        ),
    )
    .await
    .expect("pairing must enforce its own timeout")
    .expect_err("pairing must time out while the link button stays unpressed");

    assert!(
        matches!(err, SdkError::Timeout(_)),
        "expected a timeout, got {err:?}"
    );
}

#[tokio::test]
async fn pairing_fails_fast_on_a_non_link_button_bridge_error() {
    let (base_url, bridge) = start_mock_bridge(PairingMode::Fatal(7)).await;

    let err = pair_hue_bridge(
        HuePairingConfig::new(base_url)
            .with_poll_interval(Duration::from_millis(20))
            .with_timeout(Duration::from_secs(5)),
    )
    .await
    .expect_err("a non-101 Hue error must not be retried");

    assert_eq!(err.error_code(), "hue_pairing_error_7");
    assert_eq!(
        bridge.pairing_request_count(),
        1,
        "non-link-button errors must fail after a single attempt"
    );
}

#[tokio::test]
async fn pairing_refuses_public_and_cloud_metadata_targets() {
    // Cleartext HTTP to a non-loopback host is refused before any connection is attempted, so
    // both of these fail either as an HTTPS-policy violation or as a local-only egress denial.
    let metadata_err = pair_hue_bridge(HuePairingConfig::new("http://169.254.169.254"))
        .await
        .expect_err("cloud metadata endpoint must be denied");
    assert!(
        matches!(
            metadata_err,
            SdkError::EgressDenied(_) | SdkError::InvalidUrl(_)
        ),
        "expected EgressDenied or InvalidUrl, got {metadata_err:?}"
    );

    let public_err = pair_hue_bridge(HuePairingConfig::new("http://203.0.113.10"))
        .await
        .expect_err("public address must be denied by local-only egress");
    assert!(
        matches!(
            public_err,
            SdkError::EgressDenied(_) | SdkError::InvalidUrl(_)
        ),
        "expected EgressDenied or InvalidUrl, got {public_err:?}"
    );
}

#[tokio::test]
async fn pairing_shutdown_cancels_an_in_flight_wait() {
    let (base_url, bridge) = start_mock_bridge(PairingMode::AlwaysNotPressed).await;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        pair_hue_bridge_with_shutdown(
            HuePairingConfig::new(base_url)
                .with_poll_interval(Duration::from_millis(20))
                .with_timeout(Duration::from_secs(30)),
            shutdown_rx,
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(2), bridge.attempted.notified())
        .await
        .expect("no pairing attempt");
    shutdown_tx.send(true).unwrap();

    let err = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown failed to interrupt pairing")
        .expect("pairing task should not panic")
        .expect_err("shutdown must cancel pairing");
    assert!(
        matches!(err, SdkError::Disconnected(_)),
        "expected Disconnected, got {err:?}"
    );
}

#[tokio::test]
async fn pairing_respects_max_attempts() {
    let (base_url, bridge) = start_mock_bridge(PairingMode::AlwaysNotPressed).await;

    let err = pair_hue_bridge(
        HuePairingConfig::new(base_url)
            .with_poll_interval(Duration::from_millis(10))
            .with_timeout(Duration::from_secs(5))
            .with_max_attempts(Some(2)),
    )
    .await
    .expect_err("max_attempts must stop the polling loop");

    assert_eq!(err.error_code(), "hue_pairing_max_attempts");
    assert_eq!(bridge.pairing_request_count(), 2);
}

#[tokio::test]
async fn pairing_can_skip_the_client_key_and_omit_the_request_flag() {
    let (base_url, bridge) = start_mock_bridge(PairingMode::SuccessWithoutClientKey).await;

    let credentials = pair_hue_bridge(
        HuePairingConfig::new(base_url)
            .with_generate_client_key(false)
            .with_poll_interval(Duration::from_millis(10))
            .with_timeout(Duration::from_secs(2)),
    )
    .await
    .expect("pairing without a client key should succeed");

    let requests = bridge.take_pairing_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["devicetype"], json!(DEFAULT_PAIRING_DEVICETYPE));
    assert!(
        requests[0].get("generateclientkey").is_none(),
        "generateclientkey must be omitted when disabled"
    );

    assert_eq!(credentials.application_key(), PAIRED_APP_KEY);
    assert_eq!(credentials.client_key(), None);
    assert!(format!("{credentials:?}").contains("client_key_present: false"));
}

#[tokio::test]
async fn pairing_rejects_invalid_configuration_before_any_network_io() {
    let bad_devicetype = pair_hue_bridge(
        HuePairingConfig::new("http://127.0.0.1:1").with_devicetype("totem-adapter"),
    )
    .await
    .expect_err("a devicetype without '#' must be rejected");
    assert!(matches!(bad_devicetype, SdkError::Protocol(_)));

    let empty_app_name =
        pair_hue_bridge(HuePairingConfig::new("http://127.0.0.1:1").with_devicetype("#adapter"))
            .await
            .expect_err("an empty application name must be rejected");
    assert!(matches!(empty_app_name, SdkError::Protocol(_)));

    let zero_timeout =
        pair_hue_bridge(HuePairingConfig::new("http://127.0.0.1:1").with_timeout(Duration::ZERO))
            .await
            .expect_err("a zero pairing timeout must be rejected");
    assert!(matches!(zero_timeout, SdkError::Protocol(_)));

    let empty_url = pair_hue_bridge(HuePairingConfig::new(""))
        .await
        .expect_err("an empty base_url must be rejected");
    assert!(matches!(empty_url, SdkError::InvalidUrl(_)));
}

#[tokio::test]
async fn pairing_rejects_a_pinned_ca_that_is_not_a_certificate() {
    let err = pair_hue_bridge(
        HuePairingConfig::new("http://127.0.0.1:1").with_pinned_ca_pem(b"not-a-pem".to_vec()),
    )
    .await
    .expect_err("an invalid pinned CA PEM must be rejected");
    assert!(matches!(err, SdkError::Tls(_)));
}

#[test]
fn pairing_rejects_url_smuggling_targets() {
    for bad in [
        "http://127.0.0.1:2375/containers/x/kill?",
        "http://127.0.0.1:8080/foo#",
        "http://user:pass@127.0.0.1:8080",
        "https://127.0.0.1/extra/path",
    ] {
        let err = HuePairingConfig::new(bad)
            .validate()
            .expect_err("a smuggled pairing URL must be rejected");
        assert!(
            matches!(err, SdkError::InvalidUrl(_)),
            "{bad:?} produced {err:?}"
        );
    }
}

#[test]
fn pairing_requires_https_for_non_loopback_bridges() {
    let cleartext = HuePairingConfig::new("http://192.168.1.50")
        .validate()
        .expect_err("cleartext http to a LAN bridge must be rejected by default");
    assert!(
        matches!(cleartext, SdkError::InvalidUrl(_)),
        "got {cleartext:?}"
    );

    assert!(HuePairingConfig::new("https://192.168.1.50")
        .validate()
        .is_ok());
    assert!(HuePairingConfig::new("http://127.0.0.1:8080")
        .validate()
        .is_ok());
    assert!(HuePairingConfig::new("http://192.168.1.50")
        .with_allow_insecure_http(true)
        .validate()
        .is_ok());
}

#[test]
fn pairing_rejects_public_allowed_cidrs() {
    let err = HuePairingConfig::new("https://192.168.1.50")
        .with_allowed_cidrs(["0.0.0.0/0"])
        .validate()
        .expect_err("a catch-all CIDR must be rejected");
    assert!(matches!(err, SdkError::EgressDenied(_)), "got {err:?}");
}

#[tokio::test]
async fn pairing_rejects_an_overflowing_timeout_without_panicking() {
    let err =
        pair_hue_bridge(HuePairingConfig::new("http://127.0.0.1:1").with_timeout(Duration::MAX))
            .await
            .expect_err("a Duration::MAX timeout must be rejected, not panic");
    assert!(matches!(err, SdkError::Protocol(_)), "got {err:?}");
}

#[test]
fn pairing_rejects_a_poll_interval_below_the_minimum() {
    let err = HuePairingConfig::new("https://127.0.0.1")
        .with_poll_interval(Duration::from_millis(1))
        .validate()
        .expect_err("a poll interval below the minimum must be rejected");
    assert!(matches!(err, SdkError::Protocol(_)), "got {err:?}");
}

#[tokio::test]
async fn pairing_never_leaks_non_2xx_response_bodies() {
    let (base_url, _bridge) = start_mock_bridge(PairingMode::HttpFailure(503)).await;

    let err = pair_hue_bridge(
        HuePairingConfig::new(base_url)
            .with_poll_interval(Duration::from_millis(10))
            .with_timeout(Duration::from_secs(2)),
    )
    .await
    .expect_err("a 503 from the bridge must fail pairing");

    match err {
        SdkError::HttpStatus { status, detail } => {
            assert_eq!(status, 503);
            assert!(
                !detail.contains(BRIDGE_ERROR_BODY_MARKER),
                "error detail leaked the bridge response body: {detail}"
            );
            assert!(
                detail.contains("during pairing"),
                "error detail should be a sanitized pairing message, got {detail}"
            );
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }
}

#[tokio::test]
async fn pairing_rejects_an_empty_username_instead_of_polling_again() {
    let (base_url, bridge) = start_mock_bridge(PairingMode::EmptyUsername).await;

    let err = pair_hue_bridge(
        HuePairingConfig::new(base_url)
            .with_poll_interval(Duration::from_millis(10))
            .with_timeout(Duration::from_secs(2)),
    )
    .await
    .expect_err("a success envelope without a key must be rejected");

    assert!(matches!(err, SdkError::Protocol(_)), "got {err:?}");
    assert_eq!(
        bridge.pairing_request_count(),
        1,
        "an unusable success must not be retried"
    );
}

async fn start_https_clip_bridge(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    sse_update_payload: Option<String>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs = vec![rustls_pki_types::CertificateDer::from(cert_der)];
    let key = rustls_pki_types::PrivateKeyDer::try_from(key_der).expect("private key der");
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let put_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let put_bodies_srv = Arc::clone(&put_bodies);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let put_bodies = Arc::clone(&put_bodies_srv);
            let sse_payload = sse_update_payload.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = tls.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let content_len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + content_len {
                    let Ok(n) = tls.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let body_str = String::from_utf8_lossy(&raw[header_end..]).to_string();

                let has_key = head.lines().any(|line| {
                    line.split_once(':').is_some_and(|(k, v)| {
                        k.eq_ignore_ascii_case(HUE_APP_KEY_HEADER) && v.trim() == PAIRED_APP_KEY
                    })
                });
                if !has_key {
                    let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                    return;
                }

                if path == "/eventstream/clip/v2" {
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                    if tls.write_all(headers.as_bytes()).await.is_err() {
                        return;
                    }
                    if let Some(payload) = sse_payload {
                        let frame = format!("id: 1:0\ndata: {payload}\n\n");
                        let _ = tls.write_all(frame.as_bytes()).await;
                        let _ = tls.flush().await;
                    }
                    // Keep the SSE stream open until the client closes it.
                    let mut drain = [0u8; 64];
                    let _ = tls.read(&mut drain).await;
                    return;
                }

                let response_json = match (method, path) {
                    ("GET", "/clip/v2/resource/light") => json!({
                        "errors": [],
                        "data": [{
                            "id": LIGHT_DESK_ID,
                            "metadata": { "name": "Desk Lamp" },
                            "on": { "on": true },
                            "dimming": { "brightness": 50.0 }
                        }]
                    })
                    .to_string(),
                    ("PUT", p) if p.starts_with("/clip/v2/resource/light/") => {
                        put_bodies.lock().push(body_str);
                        json!({
                            "errors": [],
                            "data": [{ "rid": LIGHT_DESK_ID, "rtype": "light" }]
                        })
                        .to_string()
                    }
                    _ => json!({ "errors": [], "data": [] }).to_string(),
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_json.len(),
                    response_json
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (format!("https://{addr}"), put_bodies)
}

#[tokio::test]
async fn runtime_adapter_enforces_tls_spki_pin_over_https_for_rest_and_sse() {
    use base64::Engine as _;
    use totem_adapter_hue::transport::BridgeTransport;
    use totem_adapter_hue::{spki_pin_from_cert_der, HueAdapterConfig};
    use totem_adapter_sdk::schemas;

    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "001788fffe123456");
    let key_pair = rcgen::KeyPair::generate().expect("generate key");
    let cert = params.self_signed(&key_pair).expect("self-sign bridge cert");
    let cert_der = cert.der().to_vec();
    let cert_pem = cert.pem().into_bytes();
    let key_der = key_pair.serialize_der();

    let valid_pin = spki_pin_from_cert_der(&cert_der).expect("compute valid spki pin");
    let wrong_pin = format!(
        "sha256/{}",
        base64::engine::general_purpose::STANDARD.encode([0x77u8; 32])
    );

    let sse_payload = json!([{
        "id": "evt-https-1",
        "type": "update",
        "data": [{
            "id": LIGHT_DESK_ID,
            "type": "light",
            "on": { "on": false }
        }]
    }])
    .to_string();

    let (https_url, put_bodies) =
        start_https_clip_bridge(cert_der, key_der, Some(sse_payload)).await;

    // 1. Valid tls_spki_pin alone: discovery, outbound PUT, and live SSE all succeed over HTTPS.
    let harness = TestHarness::new();
    let adapter = HueAdapter::build(
        HueAdapterConfig::new(https_url.clone(), PAIRED_APP_KEY)
            .with_tls_spki_pin(valid_pin.clone()),
    )
    .expect("build SPKI-pinned adapter");
    assert_eq!(adapter.transport(), BridgeTransport::PinnedTls);
    harness.mount_app(adapter.app()).await.unwrap();
    adapter
        .wait_discovered()
        .await
        .expect("SPKI-pinned HTTPS discovery must succeed");

    let light_path = Path::new("/hue/lights/desk-lamp").unwrap();
    assert!(
        harness.bus().paths().resolve(&light_path).is_some(),
        "discovered light must be mounted"
    );

    // Initial discovery emits `on: true`, then the live SSE stream pushes `on: false`.
    let init_sw = harness
        .next_fact_matching(
            "/hue/lights/desk-lamp",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("initial discovery switch@1 fact must arrive");
    assert_eq!(init_sw.payload, json!({ "on": true }));

    let sse_sw = harness
        .next_fact_matching(
            "/hue/lights/desk-lamp",
            schemas::switch(),
            Duration::from_secs(5),
        )
        .await
        .expect("live SSE switch@1 update must arrive over SPKI-pinned HTTPS");
    assert_eq!(sse_sw.payload, json!({ "on": false }));

    // Send an outbound switch@1 PUT command over the SPKI-pinned HTTPS connection.
    let reply = harness
        .request(
            "/hue/lights/desk-lamp",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .expect("outbound PUT over SPKI-pinned HTTPS must succeed");
    assert_eq!(reply.payload, json!({ "on": true }));
    assert_eq!(
        put_bodies.lock().len(),
        1,
        "bridge must receive the authenticated PUT over HTTPS"
    );
    harness.shutdown();

    // 2. Wrong tls_spki_pin alone must fail closed and report the SPKI pin mismatch.
    let bad_harness = TestHarness::new();
    let bad_adapter = HueAdapter::build(
        HueAdapterConfig::new(https_url.clone(), PAIRED_APP_KEY)
            .with_tls_spki_pin(wrong_pin.clone()),
    )
    .expect("build wrong-pin adapter");
    assert_eq!(bad_adapter.transport(), BridgeTransport::PinnedTls);
    bad_harness.mount_app(bad_adapter.app()).await.unwrap();
    let bad_health = bad_harness
        .next_fact_matching(
            "/hue/connection",
            totem_core::SchemaName::parse("adapter.health@1").unwrap(),
            Duration::from_secs(5),
        )
        .await
        .expect("wrong tls_spki_pin must report a disconnected health fact");
    assert_eq!(bad_health.payload["status"], json!("disconnected"));
    assert!(
        bad_health.payload["reason"]
            .as_str()
            .is_some_and(|r| r.contains("SPKI pin mismatch")),
        "health reason must explain the SPKI pin mismatch, got: {}",
        bad_health.payload
    );
    assert!(
        bad_harness.bus().paths().resolve(&light_path).is_none(),
        "wrong tls_spki_pin must not mount any Things"
    );
    bad_harness.shutdown();

    // 3. Valid pinned_ca_pem + wrong tls_spki_pin must ALSO fail closed (pin is not ignored).
    let combo_bad_harness = TestHarness::new();
    let combo_bad = HueAdapter::build(
        HueAdapterConfig::new(https_url.clone(), PAIRED_APP_KEY)
            .with_pinned_ca_pem(cert_pem.clone())
            .with_tls_spki_pin(wrong_pin),
    )
    .expect("build pinned_ca_pem + wrong-pin adapter");
    combo_bad_harness.mount_app(combo_bad.app()).await.unwrap();
    let combo_health = combo_bad_harness
        .next_fact_matching(
            "/hue/connection",
            totem_core::SchemaName::parse("adapter.health@1").unwrap(),
            Duration::from_secs(5),
        )
        .await
        .expect("pinned_ca_pem + wrong tls_spki_pin must report a disconnected health fact");
    assert_eq!(combo_health.payload["status"], json!("disconnected"));
    assert!(
        combo_health.payload["reason"]
            .as_str()
            .is_some_and(|r| r.contains("SPKI pin mismatch")),
        "health reason must explain the SPKI pin mismatch, got: {}",
        combo_health.payload
    );
    assert!(
        combo_bad_harness.bus().paths().resolve(&light_path).is_none(),
        "pinned_ca_pem + wrong tls_spki_pin must not mount any Things"
    );
    combo_bad_harness.shutdown();

    // 4. Valid pinned_ca_pem + valid tls_spki_pin succeeds end-to-end.
    let combo_ok_harness = TestHarness::new();
    let combo_ok = HueAdapter::build(
        HueAdapterConfig::new(https_url, PAIRED_APP_KEY)
            .with_pinned_ca_pem(cert_pem)
            .with_tls_spki_pin(valid_pin),
    )
    .expect("build pinned_ca_pem + valid-pin adapter");
    combo_ok_harness.mount_app(combo_ok.app()).await.unwrap();
    combo_ok
        .wait_discovered()
        .await
        .expect("pinned_ca_pem + valid tls_spki_pin must complete discovery");
    assert!(combo_ok_harness.bus().paths().resolve(&light_path).is_some());
    combo_ok_harness.shutdown();
}
