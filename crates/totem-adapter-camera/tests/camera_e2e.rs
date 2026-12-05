//! End-to-end suite for `totem-adapter-camera`.
//!
//! Every test boots a real hardened `totem_core::EventBus` + `Supervisor` through
//! [`TestHarness`], serves a real upstream camera over HTTP on loopback, runs a real
//! `totem-media-proxy` listener bound to `127.0.0.1:0`, and mounts the real
//! [`CameraAdapter`] against a [`MockCameraBackend`]. Nothing is stubbed on the bus side:
//! grants, routes, retained state, capability tokens and the revocation cut-off are all
//! exercised through the public API.
//!
//! The suite proves the invariants the camera adapter exists to uphold:
//!
//! - Invariant 5 — `camera.info@1` is retained and published at startup.
//! - Invariant 10 — an offer carries a handle id only; the handle is redeemable only by the
//!   principal that requested it; and revoking a grant **for the camera adapter's own
//!   principal** kills both an outstanding offer and a live stream. A viewer's own grant
//!   revocation is not covered mid-stream (it takes effect at the viewer's next
//!   `camera.stream.request@1`); see `totem_adapter_camera::stream` for that documented gap.
//! - Invariant 11 — `camera.stream.offer@1` is `ephemeral` and never reaches a `Storage`
//!   subscriber.
//! - Acting through requests: PTZ is a request answered with a correlated response, never a
//!   write.
//! - Availability — `availability@1` reports `up` after a successful probe and `down` after
//!   three consecutive failed polls.
//! - A camera that cannot be reached at start keeps its adapter running, reads as down with a
//!   reason, and comes up on its own once it answers.
//!
//! A tiny "gateway" [`Adapter`] is mounted purely to obtain the public [`AdapterContext`] a
//! real HTTP/MCP/CLI gateway would use to redeem a handle. The camera adapter never hands its
//! own context out.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, HeaderValue};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};
use totem_adapter_camera::adapter::DEFAULT_POLL_INTERVAL;
use totem_adapter_camera::schemas::MAX_OFFER_TTL_SECS;
use totem_adapter_camera::{
    availability, camera_info, camera_stream_offer, camera_stream_request, detection,
    doorbell_ring, motion, ptz_request, ptz_response, BoundingBox, CameraAdapter,
    CameraAdapterConfig, CameraBackend, CameraError, CameraEvent, CameraState, Detection,
    DetectionKind, DoorbellRing, MockCameraBackend, MotionEvent, PtzAction, PtzCommand,
    StreamBroker, StreamOffer,
};
use totem_adapter_sdk::schemas::{adapter_error, CameraEventHistory};
use totem_adapter_sdk::{AdapterApp, EgressPolicy, SdkResult, TestHarness};
use totem_core::{
    monotonic_utc_now, Adapter, AdapterContext, AdapterHandle, AdapterManifest, BusAction,
    DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob, PrincipalId, PrincipalKind,
    Route, RouteFilter, SchemaName, SchemaPattern, SubscriberClass, Subscription,
};
use totem_media_proxy::{
    media_stream_schema, BoundMediaProxy, MediaProxyConfig, MediaProxyServer,
    MediaSourceRegistry,
};
use url::Url;
use uuid::Uuid;

/// Camera Thing path every test mounts. Generic placeholder, no real room or device name.
const CAMERA_PATH: &str = "/home/cameras/camera_1";

/// `totem-media-proxy` source id every test registers for the camera above.
const SOURCE_ID: &str = "camera_1";

/// Marker every mock upstream frame carries, so a relayed byte can be attributed to the
/// upstream camera rather than to the proxy.
const FRAME_MARKER: &str = "totem-camera-frame-";

/// Bounded wait used for anything that must arrive from the bus or the proxy.
const WAIT: Duration = Duration::from_secs(3);

/// Boxed response body used by the streaming assertions (always `Unpin`).
type BodyStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;

fn body_stream(response: reqwest::Response) -> BodyStream {
    Box::pin(response.bytes_stream())
}

// ---------------------------------------------------------------------------
// Mock upstream camera
// ---------------------------------------------------------------------------

/// A real HTTP camera on loopback that streams `multipart/x-mixed-replace` JPEG frames
/// forever, one every 15 ms.
struct MockUpstreamCamera {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl MockUpstreamCamera {
    async fn start() -> Self {
        let app = Router::new().route("/video.mjpg", get(stream_frames));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the mock upstream camera binds a loopback port");
        let addr = listener
            .local_addr()
            .expect("the mock upstream camera reports its bound address");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, task }
    }

    fn url(&self, path: &str) -> Url {
        Url::parse(&format!("http://{}{path}", self.addr))
            .expect("the mock upstream camera URL parses")
    }
}

impl Drop for MockUpstreamCamera {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn stream_frames() -> Response {
    let frames =
        tokio_stream::wrappers::IntervalStream::new(tokio::time::interval(Duration::from_millis(15)))
            .enumerate()
            .map(|(sequence, _)| {
                Ok::<Bytes, std::io::Error>(Bytes::from(format!(
                    "--frame\r\nContent-Type: image/jpeg\r\n\r\n{FRAME_MARKER}{sequence}\r\n"
                )))
            });
    let mut response = Response::new(Body::from_stream(frames));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("multipart/x-mixed-replace; boundary=frame"),
    );
    response
}

/// Counts how many upstream frames a relayed chunk carries.
fn count_frames(chunk: &[u8]) -> usize {
    let marker = FRAME_MARKER.as_bytes();
    chunk
        .windows(marker.len())
        .filter(|window| *window == marker)
        .count()
}

// ---------------------------------------------------------------------------
// Gateway adapter: the only public way to obtain an AdapterContext
// ---------------------------------------------------------------------------

/// Minimal adapter whose only job is to publish the [`AdapterContext`] the supervisor hands
/// it, exactly as a real HTTP/MCP/CLI gateway adapter would.
struct GatewayAdapter {
    manifest: AdapterManifest,
    captured: Arc<Mutex<Option<AdapterContext>>>,
}

#[async_trait]
impl Adapter for GatewayAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), totem_core::CoreError> {
        {
            let mut slot = self.captured.lock();
            *slot = Some(ctx);
        }
        let _ = shutdown.changed().await;
        Ok(())
    }
}

fn gateway_manifest() -> AdapterManifest {
    let principal =
        PrincipalId::new("/adapters/test-gateway").expect("the gateway principal path is valid");
    AdapterManifest {
        name: "test-gateway".to_string(),
        version: "0.1.0".to_string(),
        principal,
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new("/adapters/test-gateway").expect("the gateway owned prefix is valid"),
        is_policy_adapter: false,
        schemas_emitted: Vec::new(),
        schemas_accepted: Vec::new(),
        bus_grants: Vec::new(),
        sandbox: Vec::new(),
    }
}

/// Mounts the gateway adapter and returns the [`AdapterContext`] it was handed.
async fn mount_gateway(harness: &TestHarness) -> AdapterContext {
    let captured: Arc<Mutex<Option<AdapterContext>>> = Arc::new(Mutex::new(None));
    let gateway = GatewayAdapter {
        manifest: gateway_manifest(),
        captured: Arc::clone(&captured),
    };
    harness
        .mount_adapter(Arc::new(gateway))
        .await
        .expect("the gateway adapter starts under the supervisor");

    timeout(Duration::from_secs(5), async {
        loop {
            let maybe = captured.lock().clone();
            if let Some(ctx) = maybe {
                return ctx;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the gateway adapter published its AdapterContext within 5s")
}

// ---------------------------------------------------------------------------
// Bus observation helpers
// ---------------------------------------------------------------------------

/// A passive root observer that sees every event the bus dispatches, so a test can assert
/// both what did and what did not travel on the bus.
fn bus_spy(harness: &TestHarness) -> Subscription {
    harness.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 4096 },
    ))
}

/// Drains everything already dispatched to `subscription` without blocking.
fn drain(subscription: &Subscription) -> Vec<Event> {
    let mut events = Vec::new();
    while let Some(delivery) = subscription.try_recv() {
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        events.push(delivery.event);
    }
    events
}

/// Renders an event for substring assertions.
fn rendered(event: &Event) -> String {
    format!("{} {} {}", event.path, event.schema, event.payload)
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

/// Polls `condition` until it holds or `budget` runs out.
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
// Rig
// ---------------------------------------------------------------------------

/// How one test's camera is scripted.
struct RigOptions {
    /// Whether the mock camera accepts pan/tilt/zoom commands.
    ptz_supported: bool,
    /// Analytics events queued for the poll loop, oldest first.
    events: Vec<CameraEvent>,
    /// Poll interval handed to the adapter (clamped by the adapter itself).
    poll_interval: Duration,
    /// When set, every backend probe fails with this message.
    probe_failure: Option<String>,
    /// The hub's rule for keeping `detection@1` and `doorbell.ring@1` in history.
    event_history: CameraEventHistory,
}

impl Default for RigOptions {
    fn default() -> Self {
        Self {
            ptz_supported: true,
            events: Vec::new(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            probe_failure: None,
            event_history: CameraEventHistory::Kept,
        }
    }
}

/// Everything one test needs: a real bus, a real upstream camera, a real proxy and a real
/// camera adapter, all wired to one shared [`MediaSourceRegistry`].
struct Rig {
    harness: TestHarness,
    /// Kept alive for the lifetime of the test: dropping it stops the upstream camera.
    _upstream: MockUpstreamCamera,
    proxy: BoundMediaProxy,
    backend: Arc<MockCameraBackend>,
    broker: Arc<StreamBroker>,
    gateway: AdapterContext,
    camera_principal: PrincipalId,
    app: Arc<AdapterApp<CameraState>>,
    spy: Subscription,
}

impl Rig {
    /// Mounts the camera adapter and waits for it to signal readiness.
    async fn mount(&self) -> SdkResult<AdapterHandle> {
        self.harness.mount_app(Arc::clone(&self.app)).await
    }

    /// Submits a `camera.stream.request@1` and returns the parsed offer payload.
    async fn request_offer(&self) -> StreamOffer {
        let response = self
            .harness
            .request(CAMERA_PATH, camera_stream_request(), json!({}))
            .await
            .expect("the camera adapter answers a camera.stream.request@1");
        assert_eq!(
            response.schema,
            camera_stream_offer(),
            "a stream request must be answered with camera.stream.offer@1, got {}",
            response.schema
        );
        serde_json::from_value::<StreamOffer>(response.payload.clone())
            .expect("the offer payload deserialises as StreamOffer")
    }
}

async fn build_rig(options: RigOptions) -> Rig {
    let upstream = MockUpstreamCamera::start().await;
    let harness = TestHarness::new();
    harness
        .register_schema(media_stream_schema())
        .expect("media.stream@1 registers on the bus, as the media proxy adapter would");

    // One registry shared by the proxy and the camera adapter: the adapter registers the
    // camera's upstream at startup, the proxy serves it.
    let registry = Arc::new(MediaSourceRegistry::new(Arc::new(EgressPolicy::local_only([
        "127.0.0.1/32",
    ]))));

    let proxy = MediaProxyServer::with_registry(
        Arc::clone(harness.bus()),
        MediaProxyConfig::default().with_bind_addr(
            "127.0.0.1:0"
                .parse::<SocketAddr>()
                .expect("the loopback bind address parses"),
        ),
        Arc::clone(&registry),
    )
    .expect("the media proxy constructs")
    .bind_configured()
    .await
    .expect("the media proxy binds a loopback port");

    let proxy_base = Url::parse(&format!("http://{}", proxy.local_addr()))
        .expect("the bound media proxy origin parses");

    let backend = MockCameraBackend::new(upstream.url("/video.mjpg"))
        .expect("the mock backend accepts the loopback upstream URL")
        .with_ptz_supported(options.ptz_supported)
        .with_events(options.events)
        .expect("the queued camera events validate");
    let backend = match options.probe_failure {
        Some(message) => backend.with_probe_failure(message),
        None => backend,
    };
    let backend = Arc::new(backend);

    let config = CameraAdapterConfig::new(CAMERA_PATH, SOURCE_ID, proxy_base)
        .expect("the camera adapter configuration validates")
        .with_poll_interval(options.poll_interval)
        .expect("the poll interval is accepted")
        .with_event_history(options.event_history)
        .with_registry(Arc::clone(&registry));

    let adapter = CameraAdapter::new(config, Arc::clone(&backend) as Arc<dyn CameraBackend>)
        .expect("the camera adapter builds");
    let broker = adapter.broker();
    let app = Arc::new(adapter.build().expect("the camera AdapterApp builds"));
    let camera_principal = app.manifest().principal.clone();

    let spy = bus_spy(&harness);
    let gateway = mount_gateway(&harness).await;

    Rig {
        harness,
        _upstream: upstream,
        proxy,
        backend,
        broker,
        gateway,
        camera_principal,
        app,
        spy,
    }
}

// ---------------------------------------------------------------------------
// 1. Retained camera info
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_camera_info_is_published_at_startup() {
    let rig = build_rig(RigOptions::default()).await;
    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    let info = rig
        .harness
        .next_fact_matching(CAMERA_PATH, camera_info(), WAIT)
        .await
        .expect("a camera.info@1 Fact arrives on the camera path");

    assert_eq!(
        info.path.as_str(),
        CAMERA_PATH,
        "camera.info@1 must be published on the camera Thing's own path"
    );
    assert_eq!(
        info.payload["resolution"]["width"].as_u64(),
        Some(1920),
        "camera.info@1 must carry the probed resolution width, got {}",
        info.payload
    );
    assert_eq!(
        info.payload["resolution"]["height"].as_u64(),
        Some(1080),
        "camera.info@1 must carry the probed resolution height, got {}",
        info.payload
    );
    assert_eq!(
        info.payload["codecs"],
        json!(["h264"]),
        "camera.info@1 must carry the probed codec list, got {}",
        info.payload
    );
    assert_eq!(
        info.payload["ptz"],
        json!(true),
        "camera.info@1 must report PTZ support for a PTZ-capable backend, got {}",
        info.payload
    );
    assert_eq!(
        info.payload["two_way_audio"],
        json!(false),
        "camera.info@1 must report two-way audio as unsupported, got {}",
        info.payload
    );

    assert!(
        rig.harness.bus().schemas().is_retained(&camera_info()),
        "camera.info@1 must be a retained schema so a late subscriber closes the boot race"
    );
    let thing_id = rig
        .harness
        .bus()
        .paths()
        .resolve(&Path::new(CAMERA_PATH).expect("the camera path is valid"))
        .expect("the camera Thing is mounted");
    assert!(
        rig.harness
            .bus()
            .retained_event(thing_id, &camera_info())
            .is_some(),
        "the bus must hold the latest camera.info@1 in memory for replay"
    );
}

// ---------------------------------------------------------------------------
// 2. An offer is a handle, never a credential; the proxy serves the frames
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_offer_carries_only_a_handle_and_the_proxy_serves_the_frames() {
    let rig = build_rig(RigOptions::default()).await;
    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    let response = rig
        .harness
        .request(CAMERA_PATH, camera_stream_request(), json!({}))
        .await
        .expect("the camera adapter answers a camera.stream.request@1");

    assert!(
        matches!(response.kind, EventKind::Response { .. }),
        "the offer must be a correlated Response, got {:?}",
        response.kind
    );
    assert_eq!(
        response.schema,
        camera_stream_offer(),
        "a stream request must be answered with camera.stream.offer@1, got {}",
        response.schema
    );

    for field in [
        "handle_id",
        "source_id",
        "proxy_path",
        "grant_epoch",
        "expires_at",
    ] {
        assert!(
            response.payload.get(field).is_some(),
            "the offer must carry '{field}', got {}",
            response.payload
        );
    }

    let payload_text = response.payload.to_string().to_ascii_lowercase();
    for forbidden in ["totem_cap_", "bearer", "signature", "http://", "https://"] {
        assert!(
            !payload_text.contains(forbidden),
            "an offer must never carry '{forbidden}': a stored event must not be a key, got {payload_text}"
        );
    }

    let offer: StreamOffer = serde_json::from_value(response.payload.clone())
        .expect("the offer payload deserialises as StreamOffer");
    assert_eq!(
        offer.source_id, SOURCE_ID,
        "the offer must name the media-proxy source id"
    );
    assert_eq!(
        offer.proxy_path,
        format!("/streams/{SOURCE_ID}"),
        "the offer must carry the media-proxy path only, never a full URL"
    );

    let redeemed = rig
        .broker
        .redeem(&rig.gateway, &PrincipalId::root(), offer.handle_id)
        .expect("the principal that requested the handle redeems it in process");
    assert!(
        redeemed.bearer.starts_with("totem_cap_"),
        "redemption must yield a capability bearer"
    );
    assert!(
        redeemed.url.query().is_none(),
        "the redeemed URL must carry no credential in its query string"
    );
    assert_eq!(
        redeemed.grant_epoch, offer.grant_epoch,
        "the redeemed token must be bound to the epoch the offer advertised"
    );

    let stream_response = reqwest::Client::new()
        .get(redeemed.url.as_str())
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", redeemed.bearer),
        )
        .send()
        .await
        .expect("the media proxy answers the stream request");
    assert_eq!(
        stream_response.status(),
        reqwest::StatusCode::OK,
        "the proxy must serve the stream for a live, in-scope capability token"
    );

    let mut body = body_stream(stream_response);
    let first = timeout(WAIT, body.next())
        .await
        .expect("the first relayed chunk arrives within 3s")
        .expect("the proxy body is open")
        .expect("the first relayed chunk reads");
    let first_text = String::from_utf8_lossy(&first).to_string();
    assert!(
        first_text.contains(FRAME_MARKER),
        "the proxy must relay the upstream camera's frames, got {first_text:?}"
    );
    drop(body);

    for event in drain(&rig.spy) {
        assert!(
            !rendered(&event).contains(&redeemed.bearer),
            "no event on the bus may ever carry the stream bearer, but {} did",
            event.schema
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Invariant 10 revocation cut-off (the camera adapter's own grant epoch)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_the_camera_adapters_own_grants_kills_an_outstanding_offer_and_a_live_stream() {
    let rig = build_rig(RigOptions::default()).await;
    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    let first = rig.request_offer().await;
    let second = rig.request_offer().await;

    let redeemed = rig
        .broker
        .redeem(&rig.gateway, &PrincipalId::root(), first.handle_id)
        .expect("the first handle redeems while the grant is live");

    let stream_response = reqwest::Client::new()
        .get(redeemed.url.as_str())
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", redeemed.bearer),
        )
        .send()
        .await
        .expect("the media proxy answers the stream request");
    assert_eq!(
        stream_response.status(),
        reqwest::StatusCode::OK,
        "the proxy must serve the stream before revocation"
    );

    let mut body = body_stream(stream_response);
    let mut frames = 0usize;
    while frames < 2 {
        let chunk = timeout(WAIT, body.next())
            .await
            .expect("frames arrive before revocation")
            .expect("the proxy body is open")
            .expect("a relayed chunk reads");
        frames += count_frames(&chunk);
    }
    assert!(
        frames >= 2,
        "the stream must be live before revocation, saw {frames} frame markers"
    );

    // This revokes every grant for the CAMERA ADAPTER's own principal, which is the principal
    // the offer's token is bound to and the one totem-media-proxy re-checks for the whole
    // session. A viewer's own grant revocation is a different check and takes effect at that
    // viewer's next camera.stream.request@1.
    rig.harness
        .bus()
        .grants()
        .revoke_all_for_principal(&rig.camera_principal, &PrincipalId::root())
        .expect("root revokes every grant for the camera adapter's principal");

    let refused = rig
        .broker
        .redeem(&rig.gateway, &PrincipalId::root(), second.handle_id)
        .expect_err("an outstanding offer must not redeem once the grant is revoked");
    assert!(
        matches!(
            refused,
            CameraError::TokenRejected(_) | CameraError::UnknownOffer(_)
        ),
        "revocation must refuse redemption with a typed error, got {refused:?}"
    );

    let ended = time_to_end(&mut body, WAIT).await;
    assert!(
        ended.is_some(),
        "revoking the grant must stop the in-flight stream within 3s"
    );

    if let Ok(Some(Ok(chunk))) = timeout(Duration::from_millis(250), body.next()).await {
        assert_eq!(
            count_frames(&chunk),
            0,
            "no frame may be delivered after the proxy tore the stream down"
        );
    }
    drop(body);

    assert!(
        wait_until(Duration::from_secs(2), || rig
            .proxy
            .metrics()
            .streams_revoked_mid_stream
            >= 1)
        .await,
        "the proxy must record the teardown as a mid-stream revocation"
    );
    assert!(
        wait_until(Duration::from_secs(2), || rig.proxy.metrics().active_streams == 0).await,
        "the proxy must release the stream slot after revocation"
    );

    // The very same, still unexpired token can no longer open the stream.
    let retry = reqwest::Client::new()
        .get(redeemed.url.as_str())
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", redeemed.bearer),
        )
        .send()
        .await
        .expect("the retry is answered");
    assert_eq!(
        retry.status(),
        reqwest::StatusCode::FORBIDDEN,
        "a revoked principal's token must be forbidden at the proxy"
    );
}

// ---------------------------------------------------------------------------
// 3b. A handle is not transferable
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_principal_that_did_not_request_a_handle_cannot_redeem_it() {
    let rig = build_rig(RigOptions::default()).await;
    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    // The offer was requested by the root principal through the harness.
    let offer = rig.request_offer().await;

    let impostor = PrincipalId::new("/adapters/test-gateway")
        .expect("the gateway principal path is valid");
    let refused = rig
        .broker
        .redeem(&rig.gateway, &impostor, offer.handle_id)
        .expect_err("a principal that did not request the handle must not redeem it");
    assert!(
        matches!(refused, CameraError::TokenRejected(_)),
        "a mismatch must be a typed rejection, got {refused:?}"
    );
    let rendered = format!("{refused} {refused:?}");
    assert!(
        !rendered.contains(&offer.handle_id.to_string()),
        "the refusal must not name the handle, got {rendered}"
    );
    assert!(
        !rendered.contains("totem_cap_"),
        "the refusal must not name a token, got {rendered}"
    );
    assert_eq!(
        rig.broker.len(),
        1,
        "a refused redemption must not consume the offer"
    );

    rig.broker
        .redeem(&rig.gateway, &PrincipalId::root(), offer.handle_id)
        .expect("the requesting principal still redeems its own handle");
    assert!(rig.broker.is_empty());
}

// ---------------------------------------------------------------------------
// 3c. Availability is published and reacts to a failing backend
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn availability_reports_up_at_startup_and_down_after_repeated_poll_failures() {
    let rig = build_rig(RigOptions {
        poll_interval: Duration::from_millis(50),
        ..RigOptions::default()
    })
    .await;
    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    let up = rig
        .harness
        .next_fact_matching(CAMERA_PATH, availability(), WAIT)
        .await
        .expect("an availability@1 Fact arrives after the successful probe");
    assert_eq!(
        up.payload.get("status"),
        Some(&json!("up")),
        "a probed camera must report availability up, got {}",
        up.payload
    );

    // Now make every poll fail and wait for the third consecutive failure.
    rig.backend.fail_polls("the camera stopped answering");
    let down = rig
        .harness
        .next_fact_matching(CAMERA_PATH, availability(), WAIT)
        .await
        .expect("an availability@1 down Fact arrives after three failed polls");
    assert_eq!(
        down.payload.get("status"),
        Some(&json!("down")),
        "three consecutive failed polls must report availability down, got {}",
        down.payload
    );
    let reason = down
        .payload
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        !reason.is_empty() && reason.len() <= 200,
        "a down payload must carry a bounded reason, got {reason:?}"
    );
    for forbidden in ["127.0.0.1", "totem_cap_", "bearer", "password"] {
        assert!(
            !reason.contains(forbidden),
            "an availability reason must never carry '{forbidden}', got {reason:?}"
        );
    }

    rig.backend.stop_failing_polls();
    let recovered = rig
        .harness
        .next_fact_matching(CAMERA_PATH, availability(), WAIT)
        .await
        .expect("an availability@1 up Fact arrives on recovery");
    assert_eq!(
        recovered.payload.get("status"),
        Some(&json!("up")),
        "a recovered camera must report availability up again, got {}",
        recovered.payload
    );
}

// ---------------------------------------------------------------------------
// 4. Analytics on the bus; an ephemeral offer never reaches storage
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn analytics_events_reach_the_bus_and_an_ephemeral_offer_never_reaches_storage() {
    let events = vec![
        CameraEvent::Motion(MotionEvent { detected: true }),
        CameraEvent::Detection(Detection {
            kind: DetectionKind::Person,
            confidence: 0.9,
            bbox: Some(BoundingBox {
                x: 0.1,
                y: 0.2,
                width: 0.3,
                height: 0.4,
            }),
            zone: Some("kitchen".to_string()),
            observed_at: monotonic_utc_now(),
        }),
        CameraEvent::Doorbell(DoorbellRing {
            ring_id: Uuid::now_v7(),
            button: Some("front".to_string()),
            pressed_at: monotonic_utc_now(),
        }),
    ];
    let rig = build_rig(RigOptions {
        events,
        poll_interval: Duration::from_millis(50),
        ..RigOptions::default()
    })
    .await;

    // A Storage subscriber is attached before anything is emitted, so the assertion cannot
    // pass merely because the subscription was created too late.
    let storage_principal = rig
        .harness
        .register_principal(
            "/adapters/test-storage",
            PrincipalKind::Adapter,
            SubscriberClass::Storage,
        )
        .expect("the storage principal registers");
    rig.harness
        .allow(
            &storage_principal,
            BusAction::Receive,
            "/**",
            SchemaPattern::Any,
        )
        .expect("the storage subscriber's Receive grant installs");
    let storage = rig.harness.bus().subscribe(Route::observer(
        storage_principal,
        SubscriberClass::Storage,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 1024 },
    ));

    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    let motion_event = rig
        .harness
        .next_fact_matching(CAMERA_PATH, motion(), WAIT)
        .await
        .expect("a motion@1 Fact arrives on the camera path");
    assert_eq!(
        motion_event.payload.get("detected"),
        Some(&json!(true)),
        "motion@1 must carry the scripted detection state, got {}",
        motion_event.payload
    );

    let detection_event = rig
        .harness
        .next_fact_matching(CAMERA_PATH, detection(), WAIT)
        .await
        .expect("a detection@1 Fact arrives on the camera path");
    assert_eq!(
        detection_event.payload.get("kind"),
        Some(&json!("person")),
        "detection@1 must carry the scripted class, got {}",
        detection_event.payload
    );
    assert_eq!(
        detection_event.payload.get("confidence").and_then(Value::as_f64),
        Some(0.9),
        "detection@1 must carry the scripted confidence, got {}",
        detection_event.payload
    );
    assert_eq!(
        detection_event.payload["bbox"]["x"].as_f64(),
        Some(0.1),
        "detection@1 must carry the scripted bounding box, got {}",
        detection_event.payload
    );
    assert_eq!(
        detection_event.payload["bbox"]["height"].as_f64(),
        Some(0.4),
        "detection@1 must carry the scripted bounding box, got {}",
        detection_event.payload
    );

    let ring = rig
        .harness
        .next_fact_matching(CAMERA_PATH, doorbell_ring(), WAIT)
        .await
        .expect("a doorbell.ring@1 Fact arrives on the camera path");
    assert_eq!(
        ring.payload.get("button"),
        Some(&json!("front")),
        "doorbell.ring@1 must carry the scripted button label, got {}",
        ring.payload
    );
    assert!(
        ring.payload
            .get("ring_id")
            .and_then(Value::as_str)
            .is_some(),
        "doorbell.ring@1 must carry a ring id so a flow can deduplicate, got {}",
        ring.payload
    );

    // Now mint an offer while both observers are attached.
    let offer_response = rig
        .harness
        .request(CAMERA_PATH, camera_stream_request(), json!({}))
        .await
        .expect("the camera adapter answers a camera.stream.request@1");
    assert_eq!(
        offer_response.schema,
        camera_stream_offer(),
        "a stream request must be answered with camera.stream.offer@1"
    );

    let standard_offers = drain(&rig.spy)
        .iter()
        .filter(|event| event.schema == camera_stream_offer())
        .count();
    assert!(
        standard_offers >= 1,
        "a Standard observer must receive the ephemeral offer"
    );

    let storage_events = drain(&storage);
    assert!(
        storage_events
            .iter()
            .all(|event| event.schema != camera_stream_offer()),
        "an ephemeral camera.stream.offer@1 must never reach a Storage subscriber"
    );
    assert!(
        storage_events
            .iter()
            .any(|event| event.schema == camera_stream_request()),
        "the Storage subscriber must be live: it must have seen the non-ephemeral request"
    );
}

// ---------------------------------------------------------------------------
// 4b. The privacy flag keeps analytics away from Storage and Agent subscribers
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ephemeral_analytics_keeps_detections_and_doorbell_presses_away_from_storage() {
    let events = vec![
        CameraEvent::Detection(Detection {
            kind: DetectionKind::Person,
            confidence: 0.9,
            bbox: None,
            zone: Some("kitchen".to_string()),
            observed_at: monotonic_utc_now(),
        }),
        CameraEvent::Doorbell(DoorbellRing {
            ring_id: Uuid::now_v7(),
            button: Some("front".to_string()),
            pressed_at: monotonic_utc_now(),
        }),
    ];
    let rig = build_rig(RigOptions {
        events,
        poll_interval: Duration::from_millis(50),
        event_history: CameraEventHistory::LiveOnly,
        ..RigOptions::default()
    })
    .await;

    // A Storage subscriber is attached before anything is emitted.
    let storage_principal = rig
        .harness
        .register_principal(
            "/adapters/test-storage",
            PrincipalKind::Adapter,
            SubscriberClass::Storage,
        )
        .expect("the storage principal registers");
    rig.harness
        .allow(
            &storage_principal,
            BusAction::Receive,
            "/**",
            SchemaPattern::Any,
        )
        .expect("the storage subscriber's Receive grant installs");
    let storage = rig.harness.bus().subscribe(Route::observer(
        storage_principal,
        SubscriberClass::Storage,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 1024 },
    ));

    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    // The descriptors themselves carry the flag, and motion@1 is deliberately untouched.
    let schemas = rig.harness.bus().schemas();
    assert!(
        schemas.is_ephemeral(&detection()),
        "detection@1 must be ephemeral when the privacy flag is set"
    );
    assert!(
        schemas.is_ephemeral(&doorbell_ring()),
        "doorbell.ring@1 must be ephemeral when the privacy flag is set"
    );
    assert!(
        !schemas.is_ephemeral(&motion()),
        "motion@1 must never change: its descriptor is shared with the HA bridge"
    );

    let detection_event = rig
        .harness
        .next_fact_matching(CAMERA_PATH, detection(), WAIT)
        .await
        .expect("a Standard observer still receives the detection");
    assert_eq!(
        detection_event.payload.get("kind"),
        Some(&json!("person"))
    );
    rig.harness
        .next_fact_matching(CAMERA_PATH, doorbell_ring(), WAIT)
        .await
        .expect("a Standard observer still receives the doorbell press");

    let storage_events = drain(&storage);
    for forbidden in [detection(), doorbell_ring()] {
        assert!(
            storage_events
                .iter()
                .all(|event| event.schema != forbidden),
            "an ephemeral {forbidden} must never reach a Storage subscriber"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. PTZ is a request, answered and recorded
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ptz_request_is_answered_and_recorded_by_the_backend() {
    let rig = build_rig(RigOptions::default()).await;
    rig.mount()
        .await
        .expect("the PTZ-capable camera adapter becomes ready");

    let response = rig
        .harness
        .request(
            CAMERA_PATH,
            ptz_request(),
            json!({ "action": "pan_left", "speed": 0.5, "duration_ms": 250 }),
        )
        .await
        .expect("the camera adapter answers a ptz.request@1");
    assert_eq!(
        response.schema,
        ptz_response(),
        "a PTZ request must be answered with ptz.response@1, got {}",
        response.schema
    );
    assert_eq!(
        response.payload.get("ok"),
        Some(&json!(true)),
        "a PTZ answer for a supported camera must report ok, got {}",
        response.payload
    );
    assert_eq!(
        response.payload.get("action"),
        Some(&json!("pan_left")),
        "the PTZ answer must name the action it applied, got {}",
        response.payload
    );

    let log = rig.backend.ptz_log();
    assert_eq!(
        log,
        vec![PtzCommand {
            action: PtzAction::PanLeft,
            speed: Some(0.5),
            preset: None,
            duration_ms: Some(250),
        }],
        "the backend must have recorded exactly the requested PTZ command"
    );

    // A second camera whose backend cannot pan, tilt or zoom.
    let fixed = build_rig(RigOptions {
        ptz_supported: false,
        ..RigOptions::default()
    })
    .await;
    fixed
        .mount()
        .await
        .expect("the fixed camera adapter becomes ready");

    let refused = fixed
        .harness
        .request(
            CAMERA_PATH,
            ptz_request(),
            json!({ "action": "pan_left", "speed": 0.5, "duration_ms": 250 }),
        )
        .await
        .expect("a PTZ request on a fixed camera is still answered");
    assert_eq!(
        refused.schema,
        adapter_error(),
        "a PTZ request on a fixed camera must be answered with adapter.error@1, got {}",
        refused.schema
    );
    assert_eq!(
        refused.payload.get("code"),
        Some(&json!("ptz_unsupported")),
        "the error code must say the camera does not support PTZ, got {}",
        refused.payload
    );
    assert!(
        fixed.backend.ptz_log().is_empty(),
        "an unsupported PTZ request must never reach the backend"
    );
}

// ---------------------------------------------------------------------------
// 6. Malformed requests are refused
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_stream_and_ptz_requests_are_refused() {
    let rig = build_rig(RigOptions::default()).await;
    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    let cases: Vec<(&str, SchemaName, Value)> = vec![
        (
            "a stream request above the documented maximum TTL",
            camera_stream_request(),
            json!({ "ttl_secs": MAX_OFFER_TTL_SECS + 1 }),
        ),
        (
            "a PTZ request with an out-of-range speed",
            ptz_request(),
            json!({ "action": "pan_left", "speed": 5.0 }),
        ),
        (
            "a request carrying an unknown extra field",
            camera_stream_request(),
            json!({ "ttl_secs": 30, "surprise": "value" }),
        ),
    ];

    for (label, schema, payload) in cases {
        let response = rig
            .harness
            .request(CAMERA_PATH, schema.clone(), payload)
            .await
            .unwrap_or_else(|err| {
                panic!("{label}: the adapter must answer with adapter.error@1, got {err}")
            });
        assert_eq!(
            response.schema,
            adapter_error(),
            "{label}: must be answered with adapter.error@1, got {}",
            response.schema
        );
        assert_ne!(
            response.schema,
            camera_stream_offer(),
            "{label}: must never be answered with an offer"
        );
        assert_ne!(
            response.schema,
            ptz_response(),
            "{label}: must never be answered with a PTZ response"
        );
        assert_eq!(
            response.payload.get("ok"),
            Some(&json!(false)),
            "{label}: the error payload must report ok = false, got {}",
            response.payload
        );
    }

    assert_eq!(
        rig.broker.len(),
        0,
        "a refused request must never mint a stream offer"
    );
    assert!(
        rig.backend.ptz_log().is_empty(),
        "a refused PTZ request must never reach the backend"
    );
}

// ---------------------------------------------------------------------------
// 8. A request addressed to a sibling Thing moves nothing and mints nothing
// ---------------------------------------------------------------------------

/// A sibling Thing under the same parent as [`CAMERA_PATH`], owned by nobody in particular.
const SIBLING_PATH: &str = "/home/cameras/camera_2";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_addressed_to_a_sibling_thing_moves_nothing_and_mints_nothing() {
    let rig = build_rig(RigOptions::default()).await;
    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    let sibling_id = rig
        .harness
        .register_thing(
            SIBLING_PATH,
            vec![ptz_response(), camera_stream_offer()],
            vec![ptz_request(), camera_stream_request()],
        )
        .expect("the sibling Thing mounts");
    let sibling_path = Path::new(SIBLING_PATH).expect("the sibling path is valid");

    // No grant this adapter holds covers the sibling Thing: its manifest grants are scoped to
    // its own camera path.
    for grant in rig
        .harness
        .bus()
        .grants()
        .list_for_principal(&rig.camera_principal)
    {
        assert!(
            !grant.target.matches(sibling_id, &sibling_path),
            "no grant for the camera adapter may cover the sibling Thing, but {grant:?} does"
        );
    }

    // A PTZ request addressed to the sibling must never move this camera.
    let ptz = rig
        .harness
        .request(
            SIBLING_PATH,
            ptz_request(),
            json!({ "action": "pan_left", "speed": 0.5, "duration_ms": 250 }),
        )
        .await
        .expect("the bus answers a request that has no handler");
    assert!(
        matches!(ptz.kind, EventKind::Rejection { .. }),
        "a request for another adapter's Thing must be refused by the bus, got {:?}",
        ptz.kind
    );
    assert_ne!(
        ptz.schema,
        ptz_response(),
        "this camera must never answer another Thing's PTZ request"
    );
    assert!(
        rig.backend.ptz_log().is_empty(),
        "a sibling Thing's PTZ request must never reach this camera's backend"
    );

    // A stream request addressed to the sibling must never mint an offer scoped to it.
    let stream = rig
        .harness
        .request(SIBLING_PATH, camera_stream_request(), json!({}))
        .await
        .expect("the bus answers a request that has no handler");
    assert!(
        matches!(stream.kind, EventKind::Rejection { .. }),
        "a stream request for another adapter's Thing must be refused by the bus, got {:?}",
        stream.kind
    );
    assert_ne!(
        stream.schema,
        camera_stream_offer(),
        "this camera must never mint an offer for another Thing"
    );
    assert_eq!(
        rig.broker.len(),
        0,
        "a sibling Thing's stream request must never mint an offer"
    );

    // The camera's own Thing still answers.
    let own = rig
        .harness
        .request(
            CAMERA_PATH,
            ptz_request(),
            json!({ "action": "pan_left", "speed": 0.5, "duration_ms": 250 }),
        )
        .await
        .expect("the camera answers its own PTZ request");
    assert_eq!(own.schema, ptz_response());
    assert_eq!(rig.backend.ptz_log().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_for_a_replaced_thing_is_refused_by_the_handler() {
    let rig = build_rig(RigOptions::default()).await;
    rig.mount()
        .await
        .expect("the camera adapter becomes ready");

    // An explicit hardware replacement mints a brand-new ThingId at the very same path, so a
    // request to that path no longer targets the Thing this adapter mounted. The handler's own
    // ThingId check must refuse it even though the route still matches.
    rig.harness
        .bus()
        .paths()
        .replace_hardware(&Path::new(CAMERA_PATH).expect("the camera path is valid"))
        .expect("the hardware replacement succeeds");

    let refused = rig
        .harness
        .request(
            CAMERA_PATH,
            ptz_request(),
            json!({ "action": "pan_left", "speed": 0.5, "duration_ms": 250 }),
        )
        .await
        .expect("the camera adapter answers");
    assert_eq!(
        refused.schema,
        adapter_error(),
        "a request for a Thing this adapter does not serve must be refused, got {}",
        refused.schema
    );
    assert_eq!(
        refused.payload.get("code"),
        Some(&json!("not_this_camera")),
        "the refusal must say the request is not for this camera, got {}",
        refused.payload
    );
    assert!(
        rig.backend.ptz_log().is_empty(),
        "a request for a replaced Thing must never reach the backend"
    );

    let stream = rig
        .harness
        .request(CAMERA_PATH, camera_stream_request(), json!({}))
        .await
        .expect("the camera adapter answers");
    assert_eq!(stream.schema, adapter_error());
    assert_eq!(
        stream.payload.get("code"),
        Some(&json!("not_this_camera")),
        "a stream request for a replaced Thing must be refused, got {}",
        stream.payload
    );
    assert_eq!(rig.broker.len(), 0, "no offer may be minted");
}

// ---------------------------------------------------------------------------
// 9. A camera that cannot be reached at start
// ---------------------------------------------------------------------------

/// A home has several cameras, and the hub watches every camera adapter of the integration:
/// one that fails takes the others down with it. So a camera that does not answer at start
/// must not fail its adapter. It reads as down with a reason, publishes nothing it has not
/// seen, serves no stream, and keeps trying until the camera answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_camera_that_cannot_be_reached_at_start_keeps_trying_and_comes_up_when_it_answers() {
    let rig = build_rig(RigOptions {
        poll_interval: Duration::from_millis(50),
        probe_failure: Some("the device could not be reached".to_string()),
        ..RigOptions::default()
    })
    .await;

    rig.mount()
        .await
        .expect("the camera adapter keeps running while its camera does not answer");

    let down = rig
        .harness
        .next_fact_matching(CAMERA_PATH, availability(), WAIT)
        .await
        .expect("an availability@1 Fact says the camera is down");
    assert_eq!(down.payload.get("status"), Some(&json!("down")), "{}", down.payload);
    let reason = down
        .payload
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    assert!(
        reason.contains("could not be reached") && !reason.contains("127.0.0.1"),
        "the reason says why, without an address, got {reason:?}"
    );

    let principal = rig.camera_principal.clone();
    let mut reported = Vec::new();
    assert!(
        wait_until(WAIT, || {
            reported.extend(drain(&rig.spy));
            reported.iter().any(|event| {
                event.schema == SchemaName::adapter_health()
                    && event.emitter == principal
                    && event.payload.get("status") == Some(&json!("disconnected"))
            })
        })
        .await,
        "the camera's own health says it is not connected"
    );
    assert!(
        !reported.iter().any(|event| event.schema == camera_info()),
        "a camera that was never reached must not publish camera.info@1"
    );
    assert_eq!(
        rig.proxy.registry().len(),
        0,
        "a camera that was never reached must not register a media source"
    );
    let refused = rig
        .harness
        .request(CAMERA_PATH, camera_stream_request(), json!({}))
        .await
        .expect("the adapter answers");
    assert_eq!(refused.schema, adapter_error(), "no stream before the camera answers");

    // The camera comes back: the adapter brings it up on its own.
    rig.backend.stop_failing_probes();
    let up = rig
        .harness
        .next_fact_matching(CAMERA_PATH, availability(), WAIT)
        .await
        .expect("an availability@1 Fact says the camera is up");
    assert_eq!(up.payload.get("status"), Some(&json!("up")), "{}", up.payload);
    let camera = Path::new(CAMERA_PATH).expect("the camera path is valid");
    let thing_id = rig
        .harness
        .bus()
        .paths()
        .resolve(&camera)
        .expect("the camera is mounted");
    assert!(
        rig.harness
            .bus()
            .retained_event(thing_id, &camera_info())
            .is_some(),
        "camera.info@1 is published once the camera answers"
    );
    assert_eq!(rig.proxy.registry().len(), 1, "its stream is registered");
    let offer = rig.request_offer().await;
    assert_eq!(offer.source_id, SOURCE_ID);
}
