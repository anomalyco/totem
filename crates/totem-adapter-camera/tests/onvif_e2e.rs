//! Integration suite for the ONVIF backend's network-facing path.
//!
//! Every test here drives the real [`OnvifBackend`] over a real socket: a tiny
//! single-connection HTTP/1.1 server is bound to `127.0.0.1:0`, it answers with the SOAP
//! fixtures in [`fixtures`], and the backend dials it through an
//! [`EgressPolicy`](totem_adapter_sdk::EgressPolicy) that permits `127.0.0.1`.
//! Nothing is stubbed inside the backend: the bounded HTTP writer, the response parser, the
//! chunked decoder, the redirect refusal, the host/scheme pinning and the egress-validating
//! connector all run.
//!
//! The fixtures advertise the RFC 5737 documentation host `192.0.2.10`
//! ([`fixtures::DEVICE_HOST_BASE`]); each test substitutes its own loopback base URL so the
//! advertised addresses stay on the same host as the configured device service URL.
//!
//! What is asserted:
//!
//! - a conformant answer (upper-case `H264` encoding included) yields the expected
//!   capabilities, a pinned `http` stream source and an accepted PTZ command;
//! - an oversized body is refused by the size cap, after exactly one request;
//! - a chunked answer works, and a chunked answer over the cap is refused by the same cap;
//! - a server that answers and then keeps the connection open still returns promptly, because
//!   reading stops at the declared `Content-Length` instead of at end-of-stream;
//! - an `Authorization` header is sent when credentials are configured over a scheme that
//!   permits them, and configuring them over plain `http` without the opt-in is refused;
//! - a `3xx` redirect is refused and never followed;
//! - an off-host `XAddr` is refused;
//! - an off-host `GetStreamUri` answer is refused, so a camera cannot steer
//!   `totem-media-proxy` at another origin;
//! - a SOAP `Fault` is surfaced as a backend error without quoting the fault body;
//! - `ptz()` on a camera whose probe found no PTZ service is `Unsupported`;
//! - `poll_events()` really performs a liveness round trip, so it can fail, and no error ever
//!   names a network address.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use totem_adapter_camera::{
    CameraAdapterConfig, CameraBackend, CameraError, OnvifBackend, OnvifConfig, PtzAction,
    PtzCommand,
};
use totem_media_proxy::MediaStreamKind;
use url::Url;

/// SOAP fixtures used only by this integration suite.
///
/// They live here rather than in the library so no test fixture is compiled into the adapter
/// itself; the unit tests in `src/onvif.rs` keep their own `#[cfg(test)]` copies.
mod fixtures {
    /// Device base URL every fixture below advertises: the RFC 5737 documentation address
    /// `192.0.2.10`.
    pub const DEVICE_HOST_BASE: &str = "http://192.0.2.10";

    /// SOAP 1.2 `GetDeviceInformationResponse` answer.
    pub const DEVICE_INFORMATION: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetDeviceInformationResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Manufacturer>ExampleVendor</tds:Manufacturer><tds:Model>Model1</tds:Model></tds:GetDeviceInformationResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetCapabilitiesResponse` answer advertising device, media and PTZ services.
    pub const CAPABILITIES: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetCapabilitiesResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Capabilities><tds:Device><tds:XAddr>http://192.0.2.10/onvif/device_service</tds:XAddr></tds:Device><tds:Media><tds:XAddr>http://192.0.2.10/onvif/media_service</tds:XAddr></tds:Media><tds:PTZ><tds:XAddr>http://192.0.2.10/onvif/ptz_service</tds:XAddr></tds:PTZ></tds:Capabilities></tds:GetCapabilitiesResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetCapabilitiesResponse` answer advertising no PTZ service at all.
    pub const CAPABILITIES_NO_PTZ: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetCapabilitiesResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Capabilities><tds:Device><tds:XAddr>http://192.0.2.10/onvif/device_service</tds:XAddr></tds:Device><tds:Media><tds:XAddr>http://192.0.2.10/onvif/media_service</tds:XAddr></tds:Media></tds:Capabilities></tds:GetCapabilitiesResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetCapabilitiesResponse` answer whose Media `XAddr` points at another host
    /// (`198.51.100.7`, RFC 5737 documentation range), which must be refused.
    pub const CAPABILITIES_OFF_HOST: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetCapabilitiesResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Capabilities><tds:Device><tds:XAddr>http://192.0.2.10/onvif/device_service</tds:XAddr></tds:Device><tds:Media><tds:XAddr>http://198.51.100.7/onvif/media_service</tds:XAddr></tds:Media><tds:PTZ><tds:XAddr>http://192.0.2.10/onvif/ptz_service</tds:XAddr></tds:PTZ></tds:Capabilities></tds:GetCapabilitiesResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetProfilesResponse` answer with a main `H264` profile and a `JPEG` sub-stream
    /// that hints at an audio output.
    pub const PROFILES: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetProfilesResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:Profiles token=\"profile_1\" fixed=\"true\"><tt:Name xmlns:tt=\"http://www.onvif.org/ver10/schema\">main</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles><trt:Profiles token=\"profile_2\"><tt:Name xmlns:tt=\"http://www.onvif.org/ver10/schema\">sub</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>JPEG</tt:Encoding><tt:Resolution><tt:Width>640</tt:Width><tt:Height>480</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration><tt:AudioOutputConfiguration><tt:Name>talkback</tt:Name></tt:AudioOutputConfiguration></trt:Profiles></trt:GetProfilesResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetStreamUriResponse` answer carrying an `http://` URI on the device host, with
    /// no explicit port so a test can substitute its own device base URL (host **and** port).
    pub const STREAM_URI_HTTP: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetStreamUriResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:MediaUri><tt:Uri xmlns:tt=\"http://www.onvif.org/ver10/schema\">http://192.0.2.10/mjpeg/stream?channel=1</tt:Uri></trt:MediaUri></trt:GetStreamUriResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetStreamUriResponse` answer carrying an `http://` URI on **another** host
    /// (`198.51.100.7`, RFC 5737 documentation range), which must be refused so a camera cannot
    /// steer `totem-media-proxy` at another origin.
    pub const STREAM_URI_OFF_HOST: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetStreamUriResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:MediaUri><tt:Uri xmlns:tt=\"http://www.onvif.org/ver10/schema\">http://198.51.100.7:8080/mjpeg/stream</tt:Uri></trt:MediaUri></trt:GetStreamUriResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `Fault` answer.
    pub const FAULT: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text>ter:NotAuthorized</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>";

    /// Empty SOAP 1.2 envelope, used as the answer to a PTZ command a device accepted.
    pub const EMPTY_ENVELOPE: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body/></s:Envelope>";
}

/// Bounded wait for anything that must arrive over a socket.
const WAIT: Duration = Duration::from_secs(5);

/// Upper bound on a single request this test server will buffer.
const MAX_REQUEST_BYTES: usize = 256 * 1024;

/// How long a "keeps the connection open" server holds a socket after answering.
const KEEP_OPEN: Duration = Duration::from_secs(30);

/// One scripted answer: a substring of the request and the raw HTTP response.
type Answer = (String, Vec<u8>);

/// A tiny HTTP/1.1 server serving this crate's SOAP fixtures, one task per connection.
struct FixtureServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl FixtureServer {
    /// Binds `127.0.0.1:0`, builds the scripted answers from the bound base URL and serves
    /// them, first match wins, closing each connection after answering.
    async fn start_with<F>(build: F) -> Self
    where
        F: FnOnce(&str) -> Vec<Answer>,
    {
        Self::start(build, false).await
    }

    /// Like [`Self::start_with`], but never closes a connection: it answers and then holds the
    /// socket open, which is what a device that ignores `Connection: close` does.
    async fn start_keeping_open<F>(build: F) -> Self
    where
        F: FnOnce(&str) -> Vec<Answer>,
    {
        Self::start(build, true).await
    }

    async fn start<F>(build: F, keep_open: bool) -> Self
    where
        F: FnOnce(&str) -> Vec<Answer>,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the fixture server binds a loopback port");
        let addr = listener
            .local_addr()
            .expect("the fixture server reports its bound address");
        let base = format!("http://{addr}");
        let answers: Arc<Vec<Answer>> = Arc::new(build(&base));
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let answers = Arc::clone(&answers);
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    serve_one(stream, answers, log, keep_open).await;
                });
            }
        });
        Self {
            addr,
            requests,
            task,
        }
    }

    /// Base URL a fixture's advertised addresses are rewritten to.
    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Device service URL for [`OnvifConfig`].
    fn device_url(&self) -> Url {
        Url::parse(&format!("{}/onvif/device_service", self.base()))
            .expect("the device service URL parses")
    }

    /// How many requests the backend made.
    fn request_count(&self) -> usize {
        self.requests.lock().len()
    }

    /// Every raw request the backend wrote, oldest first.
    fn requests(&self) -> Vec<String> {
        self.requests.lock().clone()
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Reads one request, logs it, answers it and either closes or holds the connection.
async fn serve_one(
    mut stream: tokio::net::TcpStream,
    answers: Arc<Vec<Answer>>,
    log: Arc<Mutex<Vec<String>>>,
    keep_open: bool,
) {
    let request = read_request(&mut stream).await;
    log.lock().push(request.clone());
    let answer = answers
        .iter()
        .find(|(needle, _)| request.contains(needle.as_str()))
        .map(|(_, raw)| raw.clone())
        .unwrap_or_else(|| {
            not_found(&format!(
                "no scripted answer for a request of {} bytes",
                request.len()
            ))
        });
    let _ = stream.write_all(&answer).await;
    let _ = stream.flush().await;
    if keep_open {
        tokio::time::sleep(KEEP_OPEN).await;
    } else {
        let _ = stream.shutdown().await;
    }
}

/// Reads one HTTP request: headers plus a `Content-Length` body, bounded and timed out.
async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4_096];
    let read = async {
        while let Ok(read) = stream.read(&mut chunk).await {
            if read == 0 {
                break;
            }
            buf.extend_from_slice(chunk.get(..read).unwrap_or_default());
            if buf.len() > MAX_REQUEST_BYTES {
                break;
            }
            if let Some(end) = find(&buf, b"\r\n\r\n") {
                let header_end = end.saturating_add(4);
                let length = content_length(&buf).unwrap_or(0);
                if buf.len() >= header_end.saturating_add(length) {
                    break;
                }
            }
        }
    };
    let _ = tokio::time::timeout(WAIT, read).await;
    String::from_utf8_lossy(&buf).into_owned()
}

/// Returns the offset of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Parses `Content-Length` out of a raw header block.
fn content_length(raw: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(raw).to_ascii_lowercase();
    for line in text.split("\r\n") {
        if let Some(value) = line.strip_prefix("content-length:") {
            return value.trim().parse::<usize>().ok();
        }
    }
    None
}

/// Rewrites a fixture's advertised addresses onto `base`.
fn at(base: &str, fixture: &str) -> String {
    fixture.replace(fixtures::DEVICE_HOST_BASE, base)
}

/// Builds a plain `200 OK` response carrying `body`.
fn ok_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

/// Builds a `200 OK` response carrying `body` with `Transfer-Encoding: chunked`.
fn chunked_response(body: &str) -> Vec<u8> {
    let split = body.len() / 2;
    let (head, tail) = body.split_at(split);
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        head.len(),
        head,
        tail.len(),
        tail
    )
    .into_bytes()
}

/// Builds a `302 Found` response pointing at `location`.
fn redirect_response(location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Builds a `404` response for an unscripted request.
fn not_found(reason: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        reason.len(),
        reason
    )
    .into_bytes()
}

/// The answers a conformant `probe()`, `stream_source()` and `ptz()` need.
fn conformant_answers(base: &str) -> Vec<Answer> {
    vec![
        (
            "GetDeviceInformation".to_string(),
            ok_response(&at(base, fixtures::DEVICE_INFORMATION)),
        ),
        (
            "GetCapabilities".to_string(),
            ok_response(&at(base, fixtures::CAPABILITIES)),
        ),
        (
            "GetProfiles".to_string(),
            ok_response(&at(base, fixtures::PROFILES)),
        ),
        (
            "GetStreamUri".to_string(),
            ok_response(&at(base, fixtures::STREAM_URI_HTTP)),
        ),
        (
            "ContinuousMove".to_string(),
            ok_response(fixtures::EMPTY_ENVELOPE),
        ),
        ("Stop".to_string(), ok_response(fixtures::EMPTY_ENVELOPE)),
        (
            "GotoPreset".to_string(),
            ok_response(fixtures::EMPTY_ENVELOPE),
        ),
    ]
}

/// Builds the backend for `server`, deriving its egress policy from an adapter config whose
/// only declared egress is loopback — which is what permits `127.0.0.1`.
fn backend_for(onvif: OnvifConfig) -> OnvifBackend {
    let adapter = CameraAdapterConfig::new(
        "/home/cameras/camera_1",
        "camera_1",
        Url::parse("http://127.0.0.1:8080").expect("the loopback proxy origin parses"),
    )
    .expect("the adapter configuration validates")
    .with_egress_cidrs(["127.0.0.1/32"])
    .expect("loopback egress is strictly local");
    OnvifBackend::from_adapter_config(&adapter, onvif).expect("the backend validates")
}

/// Asserts that no error carries a network address, a token or a credential.
fn assert_address_free(err: &CameraError) {
    let rendered = format!("{err} {err:?}");
    for forbidden in [
        "127.0.0.1",
        "192.0.2.10",
        "198.51.100.7",
        "totem_cap_",
        "Basic ",
        "password",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "an error must never carry '{forbidden}', got {rendered}"
        );
    }
}

fn pan_left() -> PtzCommand {
    PtzCommand {
        action: PtzAction::PanLeft,
        speed: Some(0.5),
        preset: None,
        duration_ms: Some(250),
    }
}

#[tokio::test]
async fn a_conformant_answer_yields_the_expected_capabilities_source_and_ptz() {
    let server = FixtureServer::start_with(conformant_answers).await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    let capabilities = backend.probe().await.expect("a conformant probe succeeds");
    assert_eq!(capabilities.resolution.width, 1920);
    assert_eq!(capabilities.resolution.height, 1080);
    assert_eq!(
        capabilities.codecs,
        vec!["h264".to_string()],
        "a conformant upper-case H264 encoding must be accepted and normalised"
    );
    assert!(capabilities.ptz, "the device advertises a PTZ service");
    assert!(
        capabilities.two_way_audio,
        "the profile set hints at an audio output"
    );
    assert_eq!(capabilities.vendor.as_deref(), Some("ExampleVendor"));
    assert_eq!(capabilities.model.as_deref(), Some("Model1"));

    let source = backend
        .stream_source()
        .await
        .expect("a pinned http stream URI is accepted");
    assert_eq!(source.kind, MediaStreamKind::HttpChunked);
    assert_eq!(
        source.upstream_url.host_str(),
        server.device_url().host_str(),
        "the stream upstream must stay on the device host"
    );
    assert!(source.upstream_headers.is_empty());

    let outcome = backend
        .ptz(&pan_left())
        .await
        .expect("a PTZ command on a PTZ-capable camera is accepted");
    assert!(outcome.applied_at <= totem_core::monotonic_utc_now());
}

#[tokio::test]
async fn an_oversized_body_is_refused_by_the_size_cap() {
    let server = FixtureServer::start_with(|_base| {
        vec![(
            "GetDeviceInformation".to_string(),
            ok_response(&"x".repeat(64 * 1024)),
        )]
    })
    .await;
    let mut onvif = OnvifConfig::new(server.device_url()).expect("the configuration validates");
    onvif.max_response_bytes = 4_096;
    onvif.validate().expect("a small body cap is valid");
    let backend = backend_for(onvif);

    let err = backend
        .probe()
        .await
        .expect_err("an oversized body must be refused");
    assert!(
        matches!(err, CameraError::Backend { .. }),
        "an oversized body must be a backend error, got {err:?}"
    );
    assert!(
        err.to_string().contains("size cap"),
        "the refusal must name the size cap it exceeded, got {err}"
    );
    assert_address_free(&err);
    assert_eq!(
        server.request_count(),
        1,
        "the size cap must stop the probe after its first answer"
    );
}

#[tokio::test]
async fn an_oversized_chunked_body_is_refused_by_the_size_cap() {
    let server = FixtureServer::start_with(|_base| {
        vec![(
            "GetDeviceInformation".to_string(),
            chunked_response(&"x".repeat(64 * 1024)),
        )]
    })
    .await;
    let mut onvif = OnvifConfig::new(server.device_url()).expect("the configuration validates");
    onvif.max_response_bytes = 4_096;
    onvif.validate().expect("a small body cap is valid");
    let backend = backend_for(onvif);

    let err = backend
        .probe()
        .await
        .expect_err("an oversized chunked body must be refused");
    assert!(
        matches!(err, CameraError::Backend { .. }),
        "an oversized chunked body must be a backend error, got {err:?}"
    );
    assert!(
        err.to_string().contains("size cap"),
        "the refusal must name the size cap it exceeded, got {err}"
    );
    assert_address_free(&err);
    assert_eq!(
        server.request_count(),
        1,
        "the size cap must stop the probe after its first answer"
    );
}

#[tokio::test]
async fn a_server_that_keeps_the_connection_open_still_returns() {
    let server = FixtureServer::start_keeping_open(conformant_answers).await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    let started = Instant::now();
    let capabilities = backend
        .probe()
        .await
        .expect("a complete answer is parsed without waiting for end-of-stream");
    assert_eq!(capabilities.codecs, vec!["h264".to_string()]);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "a device that never closes the connection must not cost the caller its whole request timeout, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        server.request_count(),
        3,
        "the probe must still make its three round trips"
    );
}

#[tokio::test]
async fn credentials_are_sent_only_over_a_scheme_that_permits_them() {
    let server = FixtureServer::start_with(conformant_answers).await;
    let device_url = server.device_url();

    // Plain http without the explicit opt-in is refused at configuration time.
    let refused = OnvifConfig::new(device_url.clone())
        .expect("the configuration validates")
        .with_credentials("camera_user", "not-a-real-password")
        .expect_err("cleartext credentials over http must be refused by default");
    assert!(matches!(refused, CameraError::InvalidConfig(_)));
    assert!(!refused.to_string().contains("camera_user"));

    // With the opt-in, the credential travels as an Authorization header and never in cleartext.
    let onvif = OnvifConfig::new(device_url)
        .expect("the configuration validates")
        .with_allow_cleartext_credentials(true)
        .with_credentials("camera_user", "not-a-real-password")
        .expect("the opt-in accepts cleartext credentials");
    let backend = backend_for(onvif);
    backend
        .poll_events()
        .await
        .expect("the liveness round trip succeeds");

    let requests = server.requests();
    assert_eq!(requests.len(), 1, "one liveness round trip was made");
    let request = requests.first().cloned().unwrap_or_default();
    assert!(
        request.contains("Authorization: Basic "),
        "a configured credential must be sent as an Authorization header, got {request}"
    );
    assert!(
        !request.contains("camera_user:not-a-real-password"),
        "the credential must never travel in cleartext"
    );
}

#[tokio::test]
async fn a_chunked_answer_works() {
    let server = FixtureServer::start_with(|base| {
        vec![
            (
                "GetDeviceInformation".to_string(),
                chunked_response(&at(base, fixtures::DEVICE_INFORMATION)),
            ),
            (
                "GetCapabilities".to_string(),
                chunked_response(&at(base, fixtures::CAPABILITIES)),
            ),
            (
                "GetProfiles".to_string(),
                chunked_response(&at(base, fixtures::PROFILES)),
            ),
        ]
    })
    .await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    let capabilities = backend
        .probe()
        .await
        .expect("a chunked answer is decoded and accepted");
    assert_eq!(capabilities.codecs, vec!["h264".to_string()]);
    assert!(capabilities.ptz);
}

#[tokio::test]
async fn a_redirect_is_refused_and_never_followed() {
    let target = FixtureServer::start_with(|_base| Vec::new()).await;
    let location = format!("{}/onvif/elsewhere", target.base());
    let server = FixtureServer::start_with(|_base| {
        vec![
            (
                "GetDeviceInformation".to_string(),
                redirect_response(&location),
            ),
            ("GetCapabilities".to_string(), redirect_response(&location)),
            ("GetProfiles".to_string(), redirect_response(&location)),
        ]
    })
    .await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    let err = backend
        .probe()
        .await
        .expect_err("a 3xx answer must be refused");
    assert!(
        matches!(err, CameraError::Backend { .. }),
        "a redirect must be a backend error, got {err:?}"
    );
    assert!(
        err.to_string().contains("302"),
        "the refusal must name the status, got {err}"
    );
    assert_address_free(&err);
    assert_eq!(
        server.request_count(),
        1,
        "a redirect must never be followed"
    );
    assert_eq!(
        target.request_count(),
        0,
        "the redirect target must never be dialled"
    );
}

#[tokio::test]
async fn an_off_host_service_address_is_refused() {
    let server = FixtureServer::start_with(|base| {
        vec![
            (
                "GetDeviceInformation".to_string(),
                ok_response(&at(base, fixtures::DEVICE_INFORMATION)),
            ),
            (
                "GetCapabilities".to_string(),
                ok_response(fixtures::CAPABILITIES_OFF_HOST),
            ),
            (
                "GetProfiles".to_string(),
                ok_response(&at(base, fixtures::PROFILES)),
            ),
        ]
    })
    .await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    let err = backend
        .probe()
        .await
        .expect_err("an off-host XAddr must be refused");
    assert!(
        matches!(err, CameraError::Backend { .. }),
        "an off-host service address must be a backend error, got {err:?}"
    );
    assert!(
        err.to_string().contains("different host"),
        "the refusal must say the host differs, got {err}"
    );
    assert_address_free(&err);
    assert_eq!(
        server.request_count(),
        2,
        "the off-host media service must never be dialled"
    );
}

#[tokio::test]
async fn an_off_host_stream_uri_is_refused() {
    let server = FixtureServer::start_with(|base| {
        let mut answers = conformant_answers(base);
        for answer in answers.iter_mut() {
            if answer.0 == "GetStreamUri" {
                answer.1 = ok_response(fixtures::STREAM_URI_OFF_HOST);
            }
        }
        answers
    })
    .await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    backend.probe().await.expect("the probe succeeds");
    let err = backend
        .stream_source()
        .await
        .expect_err("an off-host stream URI must be refused");
    assert!(
        matches!(err, CameraError::SourceRejected(_)),
        "an off-host stream URI must be SourceRejected, got {err:?}"
    );
    assert_address_free(&err);
}

#[tokio::test]
async fn a_soap_fault_is_surfaced_as_a_backend_error() {
    let server = FixtureServer::start_with(|_base| {
        vec![(
            "GetDeviceInformation".to_string(),
            ok_response(fixtures::FAULT),
        )]
    })
    .await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    let err = backend
        .probe()
        .await
        .expect_err("a SOAP Fault must fail the probe");
    assert!(
        matches!(err, CameraError::Backend { .. }),
        "a SOAP Fault must be a backend error, got {err:?}"
    );
    let rendered = err.to_string();
    assert!(
        rendered.contains("SOAP Fault"),
        "the error must say a fault was returned, got {rendered}"
    );
    assert!(
        !rendered.contains("NotAuthorized"),
        "the fault body must never be quoted, got {rendered}"
    );
    assert_address_free(&err);
}

#[tokio::test]
async fn ptz_on_a_camera_without_a_ptz_service_is_unsupported() {
    let server = FixtureServer::start_with(|base| {
        vec![
            (
                "GetDeviceInformation".to_string(),
                ok_response(&at(base, fixtures::DEVICE_INFORMATION)),
            ),
            (
                "GetCapabilities".to_string(),
                ok_response(&at(base, fixtures::CAPABILITIES_NO_PTZ)),
            ),
            (
                "GetProfiles".to_string(),
                ok_response(&at(base, fixtures::PROFILES)),
            ),
        ]
    })
    .await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    let capabilities = backend.probe().await.expect("the probe succeeds");
    assert!(!capabilities.ptz, "no PTZ service is advertised");

    let err = backend
        .ptz(&pan_left())
        .await
        .expect_err("PTZ must be unsupported");
    assert!(
        matches!(err, CameraError::Unsupported(_)),
        "a camera without a PTZ service must answer Unsupported, got {err:?}"
    );
    assert_address_free(&err);
}

#[tokio::test]
async fn poll_events_performs_a_liveness_round_trip_so_it_can_fail() {
    let server = FixtureServer::start_with(conformant_answers).await;
    let backend =
        backend_for(OnvifConfig::new(server.device_url()).expect("the configuration validates"));

    let events = backend
        .poll_events()
        .await
        .expect("a live camera answers the liveness round trip");
    assert!(
        events.is_empty(),
        "this backend implements no analytics, so it must return no events"
    );
    assert_eq!(
        server.request_count(),
        1,
        "poll_events must make exactly one liveness request"
    );

    // With the device gone the poll fails, which is what drives availability@1 down. The
    // error must stay address-free.
    server.task.abort();
    let err = backend
        .poll_events()
        .await
        .expect_err("a camera that stopped answering must fail the poll");
    assert!(
        matches!(err, CameraError::Backend { .. }),
        "a dead device must be a backend error, got {err:?}"
    );
    assert_address_free(&err);
}
