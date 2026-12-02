//! End-to-end and security regression suite for the out-of-band media proxy.
//!
//! Every test boots a real `totem_core::EventBus`, mints real HMAC-signed capability tokens,
//! serves a real upstream camera over HTTP, and drives the proxy over a real socket.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{Stream, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};
use totem_adapter_sdk::EgressPolicy;
use totem_core::{
    Adapter, BusAction, EventBus, Grant, GrantConstraints, GrantEffect, GrantTarget, Path,
    PrincipalId, PrincipalKind, SchemaPattern, SubscriberClass, Supervisor, ThingId,
};
use totem_media_proxy::{
    media_stream_schema, media_stream_schema_name, BoundMediaProxy, MediaProxyAdapter,
    MediaProxyConfig, MediaProxyError, MediaProxyServer, MediaSource, MediaStreamKind,
};
use url::Url;
use uuid::Uuid;

/// Boxed response body used by the streaming assertions (always `Unpin`).
type BodyStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;

fn body_stream(response: reqwest::Response) -> BodyStream {
    Box::pin(response.bytes_stream())
}

// ---------------------------------------------------------------------------
// Upstream mock camera
// ---------------------------------------------------------------------------

struct MockCamera {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl MockCamera {
    async fn start() -> Self {
        let app = Router::new()
            .route("/video.mjpg", get(mock_mjpeg))
            .route("/flood.mjpg", get(mock_flood))
            .route("/no-boundary", get(mock_missing_boundary))
            .route("/media/playlist.m3u8", get(mock_playlist))
            .route("/media/seg001.ts", get(mock_segment))
            .route("/redirect", get(mock_redirect));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("mock camera binds");
        let addr = listener.local_addr().expect("mock camera address");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, task }
    }

    fn url(&self, path: &str) -> Url {
        Url::parse(&format!("http://{}{path}", self.addr)).expect("mock camera URL parses")
    }
}

impl Drop for MockCamera {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn mock_mjpeg() -> Response {
    // A real multipart MJPEG stream: one `frame-N` part every 15 ms, forever.
    let stream = tokio_stream::wrappers::IntervalStream::new(tokio::time::interval(
        Duration::from_millis(15),
    ))
    .enumerate()
    .map(|(sequence, _)| {
        Ok::<Bytes, std::io::Error>(Bytes::from(format!(
            "--frame\r\nContent-Type: image/jpeg\r\n\r\nframe-{sequence}\r\n"
        )))
    });
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("multipart/x-mixed-replace; boundary=frame"),
    );
    response
}

async fn mock_flood() -> Response {
    // Fast, large chunks: a client that stops reading fills the channel immediately.
    let stream = tokio_stream::wrappers::IntervalStream::new(tokio::time::interval(
        Duration::from_millis(2),
    ))
    .map(|_| Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'x'; 32 * 1024])));
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("multipart/x-mixed-replace; boundary=frame"),
    );
    response
}

async fn mock_missing_boundary() -> Response {
    let mut response = Response::new(Body::from("--frame\r\n\r\nnot-a-real-frame\r\n"));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("multipart/x-mixed-replace"),
    );
    response
}

async fn mock_playlist() -> Response {
    let mut response = Response::new(Body::from(
        "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXTINF:1.0,\nseg001.ts\n",
    ));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.apple.mpegurl"),
    );
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("upstream_session=must-not-leak"),
    );
    response
}

async fn mock_segment() -> Response {
    let mut response = Response::new(Body::from(vec![0x47_u8; 188]));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("video/mp2t"));
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("upstream_session=must-not-leak"),
    );
    response
}

async fn mock_redirect() -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    response.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_static("http://169.254.169.254/latest/meta-data/"),
    );
    response
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn test_bus() -> Arc<EventBus> {
    let bus = EventBus::new("media-proxy-e2e");
    bus.schemas()
        .register(media_stream_schema())
        .expect("media.stream@1 registers");
    bus
}

fn mount_camera_thing(bus: &EventBus, path: &str) -> ThingId {
    bus.paths()
        .register(
            Path::new(path).expect("thing path valid"),
            vec![media_stream_schema_name()],
            Vec::new(),
        )
        .expect("camera thing mounts")
}

fn register_viewer(bus: &EventBus, path: &str) -> PrincipalId {
    let principal = PrincipalId::new(path).expect("principal path valid");
    bus.grants().register_principal(
        principal.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    principal
}

fn allow_receive(bus: &EventBus, principal: &PrincipalId, thing_id: ThingId) -> Uuid {
    bus.grants()
        .add_grant(Grant::new(
            principal.clone(),
            BusAction::Receive,
            GrantTarget::Thing(thing_id),
            SchemaPattern::Exact(media_stream_schema_name()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .expect("receive grant installs")
}

fn mint_bearer(
    bus: &EventBus,
    principal: &PrincipalId,
    thing_id: ThingId,
    ttl_secs: u64,
) -> String {
    bus.grants()
        .mint_stream_token(
            principal,
            GrantTarget::Thing(thing_id),
            SchemaPattern::Exact(media_stream_schema_name()),
            ttl_secs,
        )
        .expect("capability token mints")
        .encode_bearer()
        .expect("capability token encodes")
}

fn media_source(
    source_id: &str,
    thing_id: ThingId,
    path: &str,
    upstream_url: Url,
    kind: MediaStreamKind,
) -> MediaSource {
    MediaSource::new(
        source_id,
        thing_id,
        Path::new(path).expect("thing path valid"),
        upstream_url,
        kind,
    )
    .expect("media source is valid")
}

fn local_only() -> EgressPolicy {
    EgressPolicy::local_only(["127.0.0.1/32"])
}

async fn start_proxy(bus: Arc<EventBus>, config: MediaProxyConfig) -> BoundMediaProxy {
    MediaProxyServer::new(bus, config)
        .expect("media proxy constructs")
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("media proxy binds")
}

fn stream_url(addr: SocketAddr, path: &str) -> String {
    format!("http://{addr}{path}")
}

fn count_frames(chunk: &[u8]) -> usize {
    chunk
        .windows(6)
        .filter(|window| *window == b"frame-")
        .count()
}

async fn wait_until(budget: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(5)).await;
    }
}

// ---------------------------------------------------------------------------
// Test 1: the killer end-to-end revocation test
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_stream_terminates_immediately_when_the_grant_is_revoked() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    let grant_id = allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(media_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            camera.url("/video.mjpg"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    assert!(bearer.starts_with("totem_cap_"));

    let http = reqwest::Client::new();
    let response = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("stream request succeeds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store, private")
    );
    assert_eq!(
        response
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );

    let mut stream = response.bytes_stream();
    let mut frames = 0;
    while frames < 3 {
        let chunk = timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("initial frames arrive")
            .expect("stream is open")
            .expect("initial frame reads");
        frames += count_frames(&chunk);
    }
    assert!(proxy.metrics().streams_started >= 1);
    assert_eq!(proxy.metrics().active_streams, 1);

    // Revoke the client's Receive grant while the camera keeps streaming.
    let revoked_at = Instant::now();
    bus.grants()
        .revoke_grant(grant_id, &PrincipalId::root())
        .expect("grant revokes");

    let mut terminated = false;
    loop {
        match timeout(Duration::from_secs(1), stream.next()).await {
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(_)) | None) => {
                terminated = true;
                break;
            }
            Err(_) => break,
        }
    }
    let elapsed = revoked_at.elapsed();
    assert!(terminated, "the live stream must terminate on revocation");
    assert!(
        elapsed < Duration::from_millis(500),
        "revocation took {elapsed:?}, expected under 500ms"
    );

    // Nothing may be delivered after the stream terminates.
    if let Ok(Some(Ok(chunk))) = timeout(Duration::from_millis(250), stream.next()).await {
        assert_eq!(count_frames(&chunk), 0, "frames arrived after termination");
    }

    assert!(
        wait_until(Duration::from_secs(2), || proxy
            .metrics()
            .streams_revoked_mid_stream
            >= 1)
        .await,
        "the proxy must record a mid-stream revocation"
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await,
        "the proxy must release the stream slot after revocation"
    );

    // The exact same, still unexpired token is now forbidden.
    let retry = reqwest::Client::new()
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("retry is answered");
    assert_eq!(retry.status(), StatusCode::FORBIDDEN);
    assert!(proxy.metrics().requests_denied >= 1);

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 2: an explicit revoking Deny behaves the same way
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_deny_terminates_a_live_stream() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(media_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            camera.url("/video.mjpg"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("stream request succeeds");
    assert_eq!(response.status(), StatusCode::OK);

    let mut stream = response.bytes_stream();
    let mut frames = 0;
    while frames < 2 {
        let chunk = timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("initial frames arrive")
            .expect("stream is open")
            .expect("initial frame reads");
        frames += count_frames(&chunk);
    }

    let revoked_at = Instant::now();
    bus.grants()
        .add_revoking_deny(Grant::new(
            viewer.clone(),
            BusAction::Receive,
            GrantTarget::Thing(thing_id),
            SchemaPattern::Exact(media_stream_schema_name()),
            GrantEffect::Deny,
            PrincipalId::root(),
        ))
        .expect("revoking deny installs");

    let mut terminated = false;
    loop {
        match timeout(Duration::from_secs(1), stream.next()).await {
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(_)) | None) => {
                terminated = true;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(terminated, "a revoking Deny must terminate the live stream");
    assert!(
        revoked_at.elapsed() < Duration::from_millis(500),
        "revoking deny took {:?}",
        revoked_at.elapsed()
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await,
        "the stream slot must be released"
    );

    let retry = reqwest::Client::new()
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("retry is answered");
    assert_eq!(retry.status(), StatusCode::FORBIDDEN);

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 3: token scope, forgery, missing credentials, expiry
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_scope_and_credential_failures_are_rejected() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let front = mount_camera_thing(&bus, "/cameras/front_door");
    let back = mount_camera_thing(&bus, "/cameras/backyard");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, front);
    allow_receive(&bus, &viewer, back);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(media_source(
            "front_door",
            front,
            "/cameras/front_door",
            camera.url("/video.mjpg"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("front door source registers");
    proxy
        .register_source(media_source(
            "backyard",
            back,
            "/cameras/backyard",
            camera.url("/video.mjpg"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("backyard source registers");

    let front_bearer = mint_bearer(&bus, &viewer, front, 60);

    // Scope isolation: a front-door token cannot open the backyard stream.
    let http = reqwest::Client::new();
    let cross_scope = http
        .get(stream_url(proxy.local_addr(), "/streams/backyard"))
        .bearer_auth(&front_bearer)
        .send()
        .await
        .expect("cross-scope request is answered");
    assert_eq!(cross_scope.status(), StatusCode::FORBIDDEN);

    // Tampered signature: same payload, one character of the HMAC tag flipped.
    let decoded = totem_core::StreamCapabilityToken::decode_bearer(&front_bearer)
        .expect("minted token decodes");
    let mut forged = decoded.clone();
    let mut signature = forged.signature.clone();
    let last = signature.pop().expect("signature is non-empty");
    signature.push(if last == 'A' { 'B' } else { 'A' });
    forged.signature = signature;
    let forged_bearer = forged.encode_bearer().expect("forged token encodes");
    let forged_response = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&forged_bearer)
        .send()
        .await
        .expect("forged request is answered");
    assert_eq!(forged_response.status(), StatusCode::UNAUTHORIZED);

    // Missing Authorization header.
    let anonymous = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .send()
        .await
        .expect("anonymous request is answered");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    // A token in the query string is never accepted.
    let query_token = http
        .get(format!(
            "{}/streams/front_door?access_token={front_bearer}",
            stream_url(proxy.local_addr(), "")
        ))
        .send()
        .await
        .expect("query-token request is answered");
    assert_eq!(query_token.status(), StatusCode::UNAUTHORIZED);

    // Expired token.
    let short_bearer = mint_bearer(&bus, &viewer, front, 1);
    sleep(Duration::from_millis(1_200)).await;
    let expired = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&short_bearer)
        .send()
        .await
        .expect("expired request is answered");
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    assert!(proxy.metrics().requests_unauthorized >= 3);

    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mid_stream_token_expiry_terminates_the_stream() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(media_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            camera.url("/video.mjpg"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("front door source registers");

    // The grant epoch is untouched: only the 1 second token TTL ends this stream.
    let bearer = mint_bearer(&bus, &viewer, thing_id, 1);
    let opened_at = Instant::now();
    let response = reqwest::Client::new()
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("stream request succeeds");
    assert_eq!(response.status(), StatusCode::OK);

    let mut stream = response.bytes_stream();
    let mut frames = 0;
    while frames < 2 {
        let chunk = timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("initial frames arrive")
            .expect("stream is open")
            .expect("initial frame reads");
        frames += count_frames(&chunk);
    }

    let mut terminated = false;
    loop {
        match timeout(Duration::from_secs(3), stream.next()).await {
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(_)) | None) => {
                terminated = true;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(terminated, "the stream must end when the token expires");
    assert!(
        opened_at.elapsed() < Duration::from_millis(2_500),
        "expiry ended the stream after {:?}",
        opened_at.elapsed()
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy
            .metrics()
            .streams_expired_mid_stream
            >= 1)
        .await,
        "the proxy must record a mid-stream expiry"
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await
    );

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 4: HLS playlists, segments, traversal and header sanitisation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hls_playlist_and_segments_are_proxied_and_hardened() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/patio");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(media_source(
            "patio_hls",
            thing_id,
            "/cameras/patio",
            camera.url("/media/playlist.m3u8"),
            MediaStreamKind::Hls,
        ))
        .await
        .expect("HLS source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();

    let playlist = http
        .get(stream_url(proxy.local_addr(), "/streams/patio_hls"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("playlist request succeeds");
    assert_eq!(playlist.status(), StatusCode::OK);
    assert_eq!(
        playlist
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/vnd.apple.mpegurl")
    );
    assert_eq!(
        playlist
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store, private")
    );
    assert_eq!(
        playlist
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert!(
        playlist.headers().get(header::SET_COOKIE).is_none(),
        "upstream Set-Cookie must be stripped"
    );
    let body = playlist.text().await.expect("playlist body reads");
    assert!(body.starts_with("#EXTM3U"));

    let segment = http
        .get(stream_url(
            proxy.local_addr(),
            "/streams/patio_hls/hls/seg001.ts",
        ))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("segment request succeeds");
    assert_eq!(segment.status(), StatusCode::OK);
    assert_eq!(
        segment
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("video/mp2t")
    );
    assert!(segment.headers().get(header::SET_COOKIE).is_none());
    let segment_body = segment.bytes().await.expect("segment body reads");
    assert_eq!(segment_body.len(), 188);

    // Traversal, separators and disallowed extensions are rejected before any upstream call.
    for bad_segment in ["..%2Fsecret.ts", "..%5Csecret.ts", "payload.env"] {
        let response = http
            .get(format!(
                "{}/streams/patio_hls/hls/{bad_segment}",
                stream_url(proxy.local_addr(), "")
            ))
            .bearer_auth(&bearer)
            .send()
            .await
            .expect("traversal request is answered");
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "segment '{bad_segment}' must be rejected"
        );
    }

    // A literal `../secret.ts` request line, as a hostile client would write it.
    let mut socket = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .expect("raw socket connects");
    let raw_request = format!(
        "GET /streams/patio_hls/hls/../secret.ts HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n\r\n",
        proxy.local_addr()
    );
    socket
        .write_all(raw_request.as_bytes())
        .await
        .expect("raw request writes");
    let mut raw_response = Vec::new();
    socket
        .read_to_end(&mut raw_response)
        .await
        .expect("raw response reads");
    let raw_text = String::from_utf8_lossy(&raw_response);
    assert!(
        raw_text.starts_with("HTTP/1.1 400"),
        "raw traversal must be rejected, got: {}",
        raw_text.lines().next().unwrap_or_default()
    );

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 5: SSRF and redirect defence
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssrf_and_redirects_are_blocked() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let metadata_thing = mount_camera_thing(&bus, "/cameras/metadata");
    let public_thing = mount_camera_thing(&bus, "/cameras/public");
    let redirect_thing = mount_camera_thing(&bus, "/cameras/redirect");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, redirect_thing);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;

    // Cloud metadata address: blocked by the metadata guard even before the CIDR check.
    let metadata = proxy
        .register_source(media_source(
            "metadata",
            metadata_thing,
            "/cameras/metadata",
            Url::parse("http://169.254.169.254/latest/meta-data/").expect("url valid"),
            MediaStreamKind::HttpChunked,
        ))
        .await;
    assert_eq!(metadata.err(), Some(MediaProxyError::EgressDenied));

    // A public address outside the LocalOnly CIDR list.
    let public = proxy
        .register_source(media_source(
            "public",
            public_thing,
            "/cameras/public",
            Url::parse("http://93.184.216.34/cam.mjpg").expect("url valid"),
            MediaStreamKind::Mjpeg,
        ))
        .await;
    assert_eq!(public.err(), Some(MediaProxyError::EgressDenied));

    // A permitted camera that answers with a 302 toward the metadata endpoint.
    proxy
        .register_source(media_source(
            "redirect_cam",
            redirect_thing,
            "/cameras/redirect",
            camera.url("/redirect"),
            MediaStreamKind::HttpChunked,
        ))
        .await
        .expect("redirect source itself is permitted");

    let bearer = mint_bearer(&bus, &viewer, redirect_thing, 60);
    let redirected = reqwest::Client::new()
        .get(stream_url(proxy.local_addr(), "/streams/redirect_cam"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("redirect request is answered");
    assert_eq!(redirected.status(), StatusCode::BAD_GATEWAY);
    assert!(
        redirected.headers().get(header::LOCATION).is_none(),
        "upstream Location must never reach the client"
    );

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 6: concurrency cap and immediate permit release
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrency_cap_returns_503_and_releases_immediately() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default()
            .with_egress(local_only())
            .with_max_concurrent_streams(1),
    )
    .await;
    proxy
        .register_source(media_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            camera.url("/video.mjpg"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();

    let first = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("first stream request succeeds");
    assert_eq!(first.status(), StatusCode::OK);
    let mut first_stream = first.bytes_stream();
    let chunk = timeout(Duration::from_secs(2), first_stream.next())
        .await
        .expect("first frame arrives")
        .expect("stream is open")
        .expect("first frame reads");
    assert!(count_frames(&chunk) >= 1);

    let second = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("second stream request is answered");
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Dropping the client releases the single permit straight away.
    drop(first_stream);
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await,
        "dropping the client must release the stream slot"
    );

    let third = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("third stream request is answered");
    assert_eq!(third.status(), StatusCode::OK);

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Shared streaming helpers
// ---------------------------------------------------------------------------

/// Opens a stream and asserts the proxy answered `200`.
async fn open_stream(
    http: &reqwest::Client,
    addr: SocketAddr,
    source_id: &str,
    bearer: &str,
) -> reqwest::Response {
    let response = http
        .get(stream_url(addr, &format!("/streams/{source_id}")))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("stream request succeeds");
    assert_eq!(response.status(), StatusCode::OK);
    response
}

/// Reads until `wanted` frames have arrived.
async fn consume_frames(stream: &mut BodyStream, wanted: usize) {
    let mut frames = 0;
    while frames < wanted {
        let chunk = timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("initial frames arrive")
            .expect("stream is open")
            .expect("initial frame reads");
        frames += count_frames(&chunk);
    }
}

/// Reads until the body terminates, returning how long that took (or `None` on timeout).
async fn time_to_end(stream: &mut BodyStream, budget: Duration) -> Option<Duration> {
    let started = Instant::now();
    loop {
        let left = budget.saturating_sub(started.elapsed());
        match timeout(left, stream.next()).await {
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(_)) | None) => return Some(started.elapsed()),
            Err(_) => return None,
        }
    }
}

/// Builds an `Mjpeg` source for the mock camera's `/video.mjpg`.
fn mjpeg_source(
    source_id: &str,
    thing_id: ThingId,
    path: &str,
    camera: &MockCamera,
) -> MediaSource {
    media_source(
        source_id,
        thing_id,
        path,
        camera.url("/video.mjpg"),
        MediaStreamKind::Mjpeg,
    )
}

// ---------------------------------------------------------------------------
// C1a: a Grant TTL that expires mid-stream without bumping the epoch
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_ttl_expiry_terminates_a_live_stream() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");

    // The ONLY Receive grant carries a 250ms TTL: once it lapses, the live evaluation has
    // nothing left to match, and no `GrantEpoch` is ever bumped to announce it.
    bus.grants()
        .add_grant(
            Grant::new(
                viewer.clone(),
                BusAction::Receive,
                GrantTarget::Thing(thing_id),
                SchemaPattern::Exact(media_stream_schema_name()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_constraints(GrantConstraints {
                expires_at: Some(Utc::now() + ChronoDuration::milliseconds(250)),
                ..GrantConstraints::default()
            }),
        )
        .expect("time-limited receive grant installs");
    let epoch_before = bus.grants().current_epoch(&viewer);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(mjpeg_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            &camera,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, proxy.local_addr(), "front_door", &bearer).await;
    let mut stream = body_stream(response);
    consume_frames(&mut stream, 1).await;

    let elapsed = time_to_end(&mut stream, Duration::from_secs(3))
        .await
        .expect("the stream must end when the Grant TTL lapses");
    assert!(
        elapsed < Duration::from_millis(1_500),
        "grant TTL expiry took {elapsed:?}"
    );
    assert_eq!(
        epoch_before,
        bus.grants().current_epoch(&viewer),
        "a passing TTL alone must never bump the epoch"
    );
    assert!(!bus
        .grants()
        .list_for_principal(&viewer)
        .iter()
        .any(|grant| { grant.action == BusAction::Receive && grant.effect == GrantEffect::Allow }));
    assert!(
        wait_until(Duration::from_secs(2), || proxy
            .metrics()
            .streams_revoked_mid_stream
            >= 1)
        .await,
        "the proxy must record a mid-stream revocation"
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await
    );

    let retry = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("retry is answered");
    assert_eq!(retry.status(), StatusCode::FORBIDDEN);

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// C1b: a non-revoking `add_grant(Deny)` added mid-stream
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_revoking_deny_terminates_a_live_stream() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(mjpeg_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            &camera,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, proxy.local_addr(), "front_door", &bearer).await;
    let mut stream = body_stream(response);
    consume_frames(&mut stream, 2).await;

    let epoch_before = bus.grants().current_epoch(&viewer);
    let denied_at = Instant::now();
    bus.grants()
        .add_grant(Grant::new(
            viewer.clone(),
            BusAction::Receive,
            GrantTarget::Thing(thing_id),
            SchemaPattern::Exact(media_stream_schema_name()),
            GrantEffect::Deny,
            PrincipalId::root(),
        ))
        .expect("non-revoking deny installs");
    assert_eq!(
        epoch_before,
        bus.grants().current_epoch(&viewer),
        "a plain add_grant(Deny) must not bump the epoch"
    );

    let elapsed = time_to_end(&mut stream, Duration::from_secs(3))
        .await
        .expect("the stream must end when a Deny lands");
    assert!(
        elapsed < Duration::from_millis(1_500),
        "non-revoking deny took {elapsed:?} (revoked at {:?})",
        denied_at.elapsed()
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy
            .metrics()
            .streams_revoked_mid_stream
            >= 1)
        .await
    );

    let retry = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("retry is answered");
    assert_eq!(retry.status(), StatusCode::FORBIDDEN);

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// C1c: the Thing is replaced on its Path (hardware swap mints a new ThingId)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hardware_replacement_terminates_a_live_stream() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(mjpeg_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            &camera,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, proxy.local_addr(), "front_door", &bearer).await;
    let mut stream = body_stream(response);
    consume_frames(&mut stream, 2).await;

    let path = Path::new("/cameras/front_door").expect("path valid");
    let replacement = bus
        .paths()
        .replace_hardware(&path)
        .expect("hardware replacement succeeds");
    assert_ne!(replacement.new_id, thing_id);
    assert_eq!(bus.paths().resolve(&path), Some(replacement.new_id));

    let elapsed = time_to_end(&mut stream, Duration::from_secs(3))
        .await
        .expect("the stream must end when its Thing is replaced");
    assert!(
        elapsed < Duration::from_millis(1_500),
        "hardware replacement took {elapsed:?}"
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await
    );

    let retry = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("retry is answered");
    assert_eq!(retry.status(), StatusCode::FORBIDDEN);

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// C1d: the registered source is unregistered mid-stream
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unregistering_a_source_terminates_a_live_stream() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(mjpeg_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            &camera,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, proxy.local_addr(), "front_door", &bearer).await;
    let mut stream = body_stream(response);
    consume_frames(&mut stream, 2).await;

    assert!(proxy.registry().unregister_source("front_door").is_some());

    let elapsed = time_to_end(&mut stream, Duration::from_secs(3))
        .await
        .expect("the stream must end when its source is unregistered");
    assert!(
        elapsed < Duration::from_millis(1_500),
        "source unregistration took {elapsed:?}"
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await
    );

    // The same still-valid token can no longer name the source at all.
    let retry = http
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("retry is answered");
    assert_eq!(retry.status(), StatusCode::FORBIDDEN);

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// H1: stopping the server terminates every in-flight stream immediately
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_terminates_in_flight_streams() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(mjpeg_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            &camera,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, proxy.local_addr(), "front_door", &bearer).await;
    let mut stream = body_stream(response);
    consume_frames(&mut stream, 2).await;
    assert_eq!(proxy.metrics().active_streams, 1);

    let stopped_at = Instant::now();
    proxy.shutdown().await;
    assert!(proxy.is_shutdown());
    assert!(*proxy.shutdown_watch().borrow());

    let elapsed = time_to_end(&mut stream, Duration::from_secs(2))
        .await
        .expect("shutdown must terminate the live stream");
    assert!(
        elapsed < Duration::from_millis(1_000),
        "shutdown took {elapsed:?} (total {:?})",
        stopped_at.elapsed()
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await,
        "shutdown must release every stream slot"
    );
}

// ---------------------------------------------------------------------------
// H2: a stalled client sees an aborted body, never a silent clean truncation
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_client_errors_instead_of_ending_cleanly() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default()
            .with_egress(local_only())
            .with_stream_channel_capacity(1)
            .with_client_write_timeout(Duration::from_millis(500)),
    )
    .await;
    proxy
        .register_source(media_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            camera.url("/flood.mjpg"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, proxy.local_addr(), "front_door", &bearer).await;

    // Never poll the body: the socket buffers and the capacity-1 channel fill up, and the
    // pump's write deadline is the only thing that can end the stream.
    let mut stream = body_stream(response);
    sleep(Duration::from_millis(2_500)).await;

    let mut delivered = 0usize;
    let mut saw_error = false;
    loop {
        match timeout(Duration::from_secs(5), stream.next()).await {
            Ok(Some(Ok(chunk))) => delivered += chunk.len(),
            Ok(Some(Err(_))) => {
                saw_error = true;
                break;
            }
            Ok(None) => break,
            Err(_) => panic!("the body neither errored nor ended"),
        }
    }
    assert!(delivered > 0, "the client should have received some bytes");
    assert!(
        saw_error,
        "a stalled client must see an aborted body, never a clean end of stream"
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy.metrics().active_streams
            == 0)
        .await
    );

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// M6: revocation with a paused reader discards what is still queued
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_terminates_a_paused_client() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    let grant_id = allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default()
            .with_egress(local_only())
            .with_stream_channel_capacity(2),
    )
    .await;
    proxy
        .register_source(media_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            camera.url("/flood.mjpg"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, proxy.local_addr(), "front_door", &bearer).await;
    let mut stream = body_stream(response);

    // Read a little, then stop reading so the capacity-2 channel is backed up.
    if let Ok(Some(Ok(_))) = timeout(Duration::from_secs(2), stream.next()).await {
        // enough to prove the stream is live
    }
    sleep(Duration::from_millis(300)).await;

    bus.grants()
        .revoke_grant(grant_id, &PrincipalId::root())
        .expect("grant revokes");
    sleep(Duration::from_millis(300)).await;

    // Draining must terminate with an error rather than a clean EOF, and must finish
    // promptly instead of replaying everything that was buffered when revocation landed
    // (`RevocableBodyStream` discards the queue; see its unit test for the exact invariant).
    let mut saw_error = false;
    loop {
        match timeout(Duration::from_secs(3), stream.next()).await {
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(_))) => {
                saw_error = true;
                break;
            }
            Ok(None) => break,
            Err(_) => panic!("a revoked stream must not keep draining"),
        }
    }
    assert!(
        saw_error,
        "a revoked stream must surface an error, not a clean end of stream"
    );
    assert!(
        wait_until(Duration::from_secs(2), || proxy
            .metrics()
            .streams_revoked_mid_stream
            >= 1)
        .await
    );

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// M8: authentication happens before the source table is consulted
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_sources_never_leak_their_existence() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(mjpeg_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            &camera,
        ))
        .await
        .expect("front door source registers");

    let http = reqwest::Client::new();

    // Unauthenticated probing of an unknown source is `401`, never `404`.
    let anonymous = http
        .get(stream_url(proxy.local_addr(), "/streams/guessed_source"))
        .send()
        .await
        .expect("anonymous request is answered");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    // Even a genuine credential cannot tell an unknown source from a forbidden one.
    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let authenticated = http
        .get(stream_url(proxy.local_addr(), "/streams/guessed_source"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("authenticated probe is answered");
    assert_eq!(authenticated.status(), StatusCode::FORBIDDEN);

    // The HLS route behaves identically for an unknown source.
    let anonymous_hls = http
        .get(stream_url(
            proxy.local_addr(),
            "/streams/guessed_source/hls/seg001.ts",
        ))
        .send()
        .await
        .expect("anonymous HLS request is answered");
    assert_eq!(anonymous_hls.status(), StatusCode::UNAUTHORIZED);

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// M9: the multipart boundary is preserved, and a missing one is refused
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multipart_boundary_is_preserved_on_the_proxied_response() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(mjpeg_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            &camera,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, proxy.local_addr(), "front_door", &bearer).await;
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("multipart/x-mixed-replace; boundary=frame"),
        "the multipart boundary must survive the hop so a browser can split frames"
    );

    let mut stream = body_stream(response);
    consume_frames(&mut stream, 1).await;

    proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multipart_without_a_boundary_is_refused() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    allow_receive(&bus, &viewer, thing_id);

    let proxy = start_proxy(
        Arc::clone(&bus),
        MediaProxyConfig::default().with_egress(local_only()),
    )
    .await;
    proxy
        .register_source(media_source(
            "front_door",
            thing_id,
            "/cameras/front_door",
            camera.url("/no-boundary"),
            MediaStreamKind::Mjpeg,
        ))
        .await
        .expect("front door source registers");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let response = reqwest::Client::new()
        .get(stream_url(proxy.local_addr(), "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("request is answered");
    assert_eq!(
        response.status(),
        StatusCode::BAD_GATEWAY,
        "a multipart body without a usable boundary can never be relayed"
    );

    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// H3: the Adapter streams under a real Supervisor with zero EventBus handles
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adapter_streams_under_the_supervisor_and_revokes_mid_stream() {
    let camera = MockCamera::start().await;
    let bus = test_bus();
    let thing_id = mount_camera_thing(&bus, "/cameras/front_door");
    let viewer = register_viewer(&bus, "/principals/viewer");
    let grant_id = allow_receive(&bus, &viewer, thing_id);

    let config = MediaProxyConfig::default()
        .with_egress(local_only())
        .with_bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)));
    let adapter = MediaProxyAdapter::new(config).with_source(mjpeg_source(
        "front_door",
        thing_id,
        "/cameras/front_door",
        &camera,
    ));
    let principal = adapter.manifest().principal.clone();
    let mut addr_rx = adapter.bound_addr_watcher();

    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor
        .start_root_adapter(Arc::new(adapter))
        .expect("media proxy adapter is accepted by the supervisor");

    let addr = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(addr) = *addr_rx.borrow() {
                break addr;
            }
            addr_rx
                .changed()
                .await
                .expect("bound address watch stays open");
        }
    })
    .await
    .expect("the adapter binds its address");

    let bearer = mint_bearer(&bus, &viewer, thing_id, 60);
    let http = reqwest::Client::new();
    let response = open_stream(&http, addr, "front_door", &bearer).await;
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("multipart/x-mixed-replace; boundary=frame")
    );

    let mut stream = body_stream(response);
    consume_frames(&mut stream, 3).await;

    let revoked_at = Instant::now();
    bus.grants()
        .revoke_grant(grant_id, &PrincipalId::root())
        .expect("grant revokes");

    let elapsed = time_to_end(&mut stream, Duration::from_secs(2))
        .await
        .expect("an adapter-hosted stream must terminate on revocation");
    assert!(
        elapsed < Duration::from_millis(500),
        "revocation took {elapsed:?} (total {:?})",
        revoked_at.elapsed()
    );

    let retry = http
        .get(stream_url(addr, "/streams/front_door"))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("retry is answered");
    assert_eq!(retry.status(), StatusCode::FORBIDDEN);

    // An unauthenticated caller still learns nothing about the mounted source.
    let anonymous = http
        .get(stream_url(addr, "/streams/front_door"))
        .send()
        .await
        .expect("anonymous request is answered");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    assert!(supervisor.stop_adapter(&principal));
}

// ---------------------------------------------------------------------------
// H3: the manifest's declared egress must match the configured policy
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_refuses_a_manifest_with_a_different_egress_rule() {
    let config = MediaProxyConfig::default().with_egress(local_only());
    let mismatched = MediaProxyAdapter::default_manifest(totem_core::EgressRule::HostPattern {
        hosts: vec!["*.example.com".to_string()],
    });
    let refused = MediaProxyAdapter::with_manifest(config.clone(), mismatched);
    assert!(matches!(
        refused,
        Err(MediaProxyError::ManifestEgressMismatch)
    ));

    let matching = MediaProxyAdapter::default_manifest(config.egress.rule.clone());
    assert!(MediaProxyAdapter::with_manifest(config, matching).is_ok());
}
