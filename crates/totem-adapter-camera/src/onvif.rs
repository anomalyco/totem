//! Clean-room ONVIF backend for [`CameraBackend`](crate::backend::CameraBackend).
//!
//! This module speaks a small, deliberately narrow slice of ONVIF over SOAP 1.2: enough to
//! learn what a camera can do ([`CameraBackend::probe`]), to obtain a pullable stream address
//! ([`CameraBackend::stream_source`]) and to move a pan/tilt/zoom head
//! ([`CameraBackend::ptz`]). Everything here was written from the public specifications;
//! no XML template, client library or generated stub was taken from another project.
//!
//! # Specifications this backend follows
//!
//! - ONVIF Core Specification (device service, `GetDeviceInformation`, `GetCapabilities`,
//!   capability `XAddr` addresses, SOAP 1.2 binding):
//!   <https://www.onvif.org/specs/core/ONVIF-Core-Specification.pdf>
//! - ONVIF Media Service Specification (`GetProfiles`, profile `token` attribute,
//!   `VideoEncoderConfiguration` `Width`/`Height`/`Encoding`, `GetStreamUri` and its
//!   `StreamSetup`/`Transport`): <https://www.onvif.org/specs/srv/media/ONVIF-Media-Service-Spec.pdf>
//! - ONVIF PTZ Service Specification (`ContinuousMove` with a `Velocity` vector and an
//!   optional `Timeout`, `Stop`, `GotoPreset`):
//!   <https://www.onvif.org/specs/srv/ptz/ONVIF-PTZ-Service-Spec.pdf>
//! - RFC 2326, RTSP 1.0 (`OPTIONS` request and the `RTSP/1.0 200` status line):
//!   <https://www.rfc-editor.org/rfc/rfc2326>
//! - SOAP 1.2 Part 1 (envelope namespace `http://www.w3.org/2003/05/soap-envelope`, the
//!   `action` parameter of the `application/soap+xml` content type):
//!   <https://www.w3.org/TR/soap12-part1/>
//! - RFC 9112, HTTP/1.1 message syntax as used by the bounded request writer below:
//!   <https://www.rfc-editor.org/rfc/rfc9112>
//! - RFC 7617 (HTTP Basic authentication) and RFC 4648 (base64 alphabet):
//!   <https://www.rfc-editor.org/rfc/rfc7617>, <https://www.rfc-editor.org/rfc/rfc4648>
//!
//! # What is implemented
//!
//! - `GetDeviceInformation` for the vendor and model strings.
//! - `GetCapabilities` (category `All`) for the Media and PTZ service addresses.
//! - `GetProfiles` for the profile token, the primary video resolution, the video encoding
//!   and an audio-output hint.
//! - `GetStreamUri` with an RTP-unicast / RTSP stream setup.
//! - PTZ `ContinuousMove`, `Stop` and `GotoPreset`.
//! - An RTSP `OPTIONS` reachability probe over a bounded TCP exchange.
//!
//! # What is deliberately not implemented
//!
//! - **WS-Security `UsernameToken` digest authentication.** A device that refuses HTTP Basic
//!   (HTTP 401 or 403) is reported as [`CameraError::Unsupported`]; this adapter never
//!   silently downgrades to an unauthenticated request and never pretends a digest
//!   handshake happened.
//! - **Analytics and events.** ONVIF analytics push is vendor-specific (the ONVIF event
//!   service needs a subscription, a pull-point and vendor rule topics), so
//!   [`CameraBackend::poll_events`] performs one cheap liveness round trip
//!   (`GetDeviceInformation`) and then returns no events at all rather than inventing them.
//!   That round trip is what lets a poll fail, which is what drives `availability@1`. A
//!   camera that must report motion has to be paired with an analytics backend.
//! - **RTSP as an upstream.** `totem-media-proxy` only pulls `http(s)` upstreams, so an
//!   `rtsp://` stream URI is never returned. It is either bridged through a configured local
//!   RTSP-to-HTTP bridge or reported as [`CameraError::Unsupported`].
//! - WS-Discovery, device management, imaging, recording, replay, firmware and the ONVIF
//!   event service.
//! - A private camera certificate authority: an `https` device service URL is validated
//!   against the SDK's webpki roots. Devices with a self-signed certificate should be
//!   reached over `http` on the LAN, behind the egress policy.
//!
//! # Transport
//!
//! ONVIF is SOAP/XML. The SDK's [`HttpClient`](totem_adapter_sdk::HttpClient) serialises
//! every request body with `reqwest`'s JSON body writer, so it cannot carry an XML envelope.
//! This backend therefore writes its own minimal HTTP/1.1 request (one `POST`, an explicit
//! `Content-Length`, `Connection: close`, no redirects, no keep-alive, no compression) over
//! the SDK's egress-validating [`TcpConnector`] / [`TlsConnector`], which resolve the host
//! once, check every resolved address against the [`EgressPolicy`] and dial only the
//! validated addresses. Response headers, response bodies and chunk counts are all capped
//! (see [`MAX_HTTP_HEADER_BYTES`], [`MAX_SOAP_RESPONSE_BYTES`], [`MAX_HTTP_CHUNKS`]).
//!
//! Reading stops as soon as the message is complete — header block plus the declared
//! `Content-Length`, or a chunked body carrying its terminating zero chunk — so a device that
//! ignores `Connection: close` and holds the socket open costs the caller nothing instead of
//! the whole request timeout. A response with neither framing is still read to end-of-stream,
//! and every case stays bounded by the size caps and the request timeout.
//!
//! # Egress and grants
//!
//! The [`EgressPolicy`] handed to [`OnvifBackend::new`] is enforced for every request,
//! including every service address a camera advertises, and
//! [`CameraBackend::egress_rule`] reports it back so
//! [`CameraAdapter::new`](crate::adapter::CameraAdapter::new) can refuse a backend that would
//! dial wider than the adapter's manifest declares. The way to get that right by construction
//! is [`OnvifBackend::from_adapter_config`], which derives the policy from the very same
//! [`CameraAdapterConfig::egress_cidrs`](crate::adapter::CameraAdapterConfig::egress_cidrs)
//! the manifest declares.
//!
//! # The stream bridge is pinned like any other upstream
//!
//! A configured [`OnvifConfig::stream_bridge_url`] becomes a `totem-media-proxy` upstream, so
//! it is pinned: no query string, no fragment, a host that is loopback or inside the declared
//! egress CIDRs, and `https` unless it is on loopback. A credential embedded in the bridge URL
//! is stripped and passed to the proxy as an upstream `Authorization` header, never registered
//! inside the upstream URL. The bridge is a separate origin from the camera, so a plain `http`
//! bridge on loopback does not downgrade the device transport.
//!
//! # What a camera cannot make this adapter do
//!
//! Every URL a device supplies — an advertised service `XAddr` and an `http(s)`
//! `GetStreamUri` answer — is pinned before it is dialled or registered:
//!
//! - it must be `http` or `https`;
//! - it must carry no embedded credentials;
//! - its host must equal the configured device service URL's host, compared
//!   case-insensitively;
//! - an advertised service address must use **exactly** the device URL's scheme, so a device
//!   can never downgrade `https` to `http`; a `GetStreamUri` answer must use a scheme **no
//!   weaker** than the device URL's, so an `https` device can never hand back an `http`
//!   stream URI.
//!
//! Anything else is refused ([`CameraError::Backend`] for a service address,
//! [`CameraError::SourceRejected`] for a stream URI), so a compromised camera or a LAN
//! man-in-the-middle cannot steer this adapter — or `totem-media-proxy` through it — at
//! another origin. The **port is deliberately not pinned**: real ONVIF devices advertise a
//! different media or PTZ port on the same host, and pinning it would break conformant
//! cameras. The consequence is that a device may send this adapter's Basic credential to a
//! different port on the same host, which is why credentials over `http` are refused unless
//! [`OnvifConfig::allow_cleartext_credentials`] is set.
//!
//! # Credentials
//!
//! Credentials are optional, are only ever sent as an `Authorization: Basic` header, are
//! never logged, never emitted, never included in an error message and are printed as
//! `[redacted]` by the `Debug` implementations in this module. **Basic authentication over
//! `http` sends the password in cleartext**, so when credentials are configured and the device
//! service URL is `http`, this backend refuses to send them unless
//! [`OnvifConfig::allow_cleartext_credentials`] is explicitly enabled; enabling it logs one
//! warning at construction, not one per request. A backend that holds a raw password must also
//! be paired with
//! [`CameraAdapterConfig::camera_secret_handle`](crate::adapter::CameraAdapterConfig::camera_secret_handle)
//! so the manifest declares `secret_mode: direct` and the raw secret material is flagged at
//! install (PRIMITIVES decision 6); [`CameraBackend::holds_direct_secret`] reports that this
//! backend holds one, and
//! [`CameraAdapter::new`](crate::adapter::CameraAdapter::new) refuses the pairing when the
//! handle is missing.
//!
//! # Invariants upheld here
//!
//! - Nothing in this module panics: every slice access on untrusted data goes through
//!   `get`, every arithmetic step is saturating or checked, and every collection and string
//!   derived from a camera answer is capped by a documented constant.
//! - No response body is ever quoted in an error, because a device can echo credentials in
//!   a fault or an error page. Only our own operation name and the HTTP status appear.
//! - No network address ever appears in an error or on the bus: a connect or transport
//!   failure is reported as the fixed phrase "the device could not be reached", and an
//!   egress refusal as [`CameraError::EgressDenied`] with a fixed message. The SDK's own
//!   detail, which names the host and port, is kept for a debug-level log only.
//! - An unparseable, oversized or missing answer is [`CameraError::Backend`]; a capability
//!   that cannot be determined is never guessed and never defaulted.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use totem_adapter_sdk::{
    AsyncStream, EgressPolicy, StreamConnector, TcpConnector, TlsConnector, TlsConnectorConfig,
};
use totem_adapter_sdk::totem_core::EgressRule;
use totem_media_proxy::MediaStreamKind;
use url::Url;

use crate::adapter::CameraAdapterConfig;
use crate::backend::{
    BackendStreamSource, CameraBackend, CameraCapabilities, CameraEvent, PtzCommand, PtzOutcome,
};
use crate::error::{CameraError, CameraResult};
use crate::schemas::{is_valid_codec, is_valid_label, PtzAction, Resolution};

/// Backend name reported by [`CameraBackend::name`] and used in [`CameraError::Backend`].
const BACKEND_NAME: &str = "onvif";

/// `User-Agent` sent on every HTTP and RTSP request this backend writes.
pub const USER_AGENT: &str = "totem-adapter-camera";

/// Hard cap on a SOAP response body this backend will read (256 KiB).
pub const MAX_SOAP_RESPONSE_BYTES: usize = 262_144;

/// Hard cap on the bytes read from an RTSP `OPTIONS` reply.
pub const MAX_RTSP_RESPONSE_BYTES: usize = 8_192;

/// Hard cap on a SOAP request this backend will write (64 KiB).
pub const MAX_SOAP_REQUEST_BYTES: usize = 65_536;

/// Hard cap on the response header block this backend will read.
pub const MAX_HTTP_HEADER_BYTES: usize = 16_384;

/// Hard cap on the number of chunks in a `Transfer-Encoding: chunked` response.
pub const MAX_HTTP_CHUNKS: usize = 4_096;

/// Hard cap on the request target (path plus query) this backend will write.
pub const MAX_REQUEST_TARGET_LEN: usize = 1_024;

/// Maximum length of any text extracted from a camera answer (256 characters).
///
/// The cap is deliberately larger than [`crate::schemas::MAX_LABEL_LEN`] and than
/// [`MAX_TOKEN_LEN`], so truncating an oversized value can never turn it into one that
/// passes the stricter validators: an over-long label or token is still rejected.
pub const MAX_PARSED_TEXT_LEN: usize = 256;

/// Maximum number of characters fed to the XML entity decoder before sanitising.
pub const MAX_UNESCAPE_INPUT_CHARS: usize = 2_048;

/// Maximum number of element matches [`extract_all_element_text`] and the profile scan
/// will collect.
pub const MAX_ELEMENT_MATCHES: usize = 32;

/// Maximum length of an ONVIF token (profile token, preset token).
pub const MAX_TOKEN_LEN: usize = 64;

/// Maximum length of a camera username or password.
pub const MAX_CREDENTIAL_LEN: usize = 128;

/// Default per-request timeout (5 seconds).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest per-request timeout this backend accepts (60 seconds).
pub const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Default PTZ speed used when a command carries none.
pub const DEFAULT_PTZ_SPEED: f64 = 0.5;

/// Longest PTZ move duration this backend will ask a camera for.
pub const MAX_PTZ_TIMEOUT_MS: u64 = 60_000;

/// ONVIF device service WSDL namespace.
const NS_DEVICE: &str = "http://www.onvif.org/ver10/device/wsdl";
/// ONVIF media service WSDL namespace.
const NS_MEDIA: &str = "http://www.onvif.org/ver10/media/wsdl";
/// ONVIF PTZ service WSDL namespace.
const NS_PTZ: &str = "http://www.onvif.org/ver20/ptz/wsdl";
/// ONVIF schema namespace for the `tt:` types used inside media and PTZ bodies.
const NS_SCHEMA: &str = "http://www.onvif.org/ver10/schema";
/// SOAP 1.2 envelope namespace.
const NS_SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";

/// SOAP action for the device service `GetDeviceInformation` operation.
const ACTION_DEVICE_INFORMATION: &str = "http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation";
/// SOAP action for the device service `GetCapabilities` operation.
const ACTION_CAPABILITIES: &str = "http://www.onvif.org/ver10/device/wsdl/GetCapabilities";
/// SOAP action for the media service `GetProfiles` operation.
const ACTION_PROFILES: &str = "http://www.onvif.org/ver10/media/wsdl/GetProfiles";
/// SOAP action for the media service `GetStreamUri` operation.
const ACTION_STREAM_URI: &str = "http://www.onvif.org/ver10/media/wsdl/GetStreamUri";
/// SOAP action for the PTZ service `ContinuousMove` operation.
const ACTION_CONTINUOUS_MOVE: &str = "http://www.onvif.org/ver20/ptz/wsdl/ContinuousMove";
/// SOAP action for the PTZ service `Stop` operation.
const ACTION_STOP: &str = "http://www.onvif.org/ver20/ptz/wsdl/Stop";
/// SOAP action for the PTZ service `GotoPreset` operation.
const ACTION_GOTO_PRESET: &str = "http://www.onvif.org/ver20/ptz/wsdl/GotoPreset";

/// Default RTSP port used when an `rtsp://` URL carries none (RFC 2326 registers 554).
const DEFAULT_RTSP_PORT: u16 = 554;
/// Default RTSP-over-TLS port used when an `rtsps://` URL carries none.
const DEFAULT_RTSPS_PORT: u16 = 322;

/// Configuration for [`OnvifBackend`].
///
/// Credentials are optional and are redacted by the `Debug` implementation: only the URL
/// origin of each endpoint is printed, never a path, a query or a secret.
#[derive(Clone)]
pub struct OnvifConfig {
    /// `http` or `https` URL of the camera's device service (the ONVIF "device service"
    /// endpoint a vendor documents, for example `http://192.0.2.10/onvif/device_service`).
    pub device_service_url: Url,
    /// Optional username sent as HTTP Basic authentication.
    pub username: Option<String>,
    /// Optional password sent as HTTP Basic authentication.
    pub password: Option<String>,
    /// Optional media profile token to use instead of the first advertised profile.
    pub profile_token: Option<String>,
    /// Optional `http(s)` URL of a local RTSP-to-HTTP bridge, required when the camera only
    /// offers an `rtsp://` stream.
    ///
    /// The bridge becomes a `totem-media-proxy` upstream, so it is pinned like one: it must
    /// carry no query string and no fragment, its host must be loopback or inside this
    /// adapter's declared egress CIDRs (checked in [`OnvifBackend::new`]), and a non-loopback
    /// bridge must use `https`. A credential embedded in the bridge URL is never registered
    /// as part of the upstream URL: it is stripped and passed to the proxy as an upstream
    /// `Authorization` header instead.
    pub stream_bridge_url: Option<Url>,
    /// Per-request timeout applied to connect, write and read.
    pub request_timeout: Duration,
    /// Maximum response body this backend reads, capped at [`MAX_SOAP_RESPONSE_BYTES`].
    pub max_response_bytes: usize,
    /// When `true`, [`CameraBackend::stream_source`] verifies an RTSP endpoint with
    /// [`OnvifBackend::rtsp_options_probe`] before handing out a bridged source.
    pub rtsp_probe: bool,
    /// When `true`, HTTP Basic credentials may be sent over a plain `http` device service URL.
    ///
    /// Defaults to `false`, because Basic authentication over `http` sends the password in
    /// cleartext. With credentials configured and an `http` device URL, this backend refuses
    /// to send them unless this flag is set, and logs a warning when it is.
    pub allow_cleartext_credentials: bool,
}

impl fmt::Debug for OnvifConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnvifConfig")
            .field(
                "device_service_url",
                &self.device_service_url.origin().ascii_serialization(),
            )
            .field(
                "credentials",
                &if self.username.is_some() {
                    "[redacted]"
                } else {
                    "[none]"
                },
            )
            .field("profile_token", &self.profile_token)
            .field(
                "stream_bridge_url",
                &self
                    .stream_bridge_url
                    .as_ref()
                    .map(|url| url.origin().ascii_serialization()),
            )
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("rtsp_probe", &self.rtsp_probe)
            .field(
                "allow_cleartext_credentials",
                &self.allow_cleartext_credentials,
            )
            .finish()
    }
}

impl OnvifConfig {
    /// Creates a configuration with sane defaults: a 5 second timeout, a 256 KiB response
    /// cap, no credentials, no bridge, no RTSP probe and no cleartext credentials.
    ///
    /// The URL is validated immediately (see [`OnvifConfig::validate`]).
    pub fn new(device_service_url: Url) -> CameraResult<Self> {
        let config = Self {
            device_service_url,
            username: None,
            password: None,
            profile_token: None,
            stream_bridge_url: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: MAX_SOAP_RESPONSE_BYTES,
            rtsp_probe: false,
            allow_cleartext_credentials: false,
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the HTTP Basic credentials used for every request.
    ///
    /// Both values must be printable ASCII of at most [`MAX_CREDENTIAL_LEN`] bytes, and the
    /// username may not contain `:`. Neither value is ever echoed in an error.
    ///
    /// Credentials over a plain `http` device service URL are refused unless
    /// [`OnvifConfig::with_allow_cleartext_credentials`] was called first: Basic
    /// authentication sends the password in cleartext, so the caller has to say so
    /// explicitly.
    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> CameraResult<Self> {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self.validate()?;
        Ok(self)
    }

    /// Allows HTTP Basic credentials to be sent over a plain `http` device service URL.
    ///
    /// This is an explicit opt-in to sending a password in cleartext on the LAN. It only has
    /// an effect when credentials are configured; enabling it logs a warning.
    pub fn with_allow_cleartext_credentials(mut self, allow: bool) -> Self {
        self.allow_cleartext_credentials = allow;
        self
    }

    /// Selects the media profile to use instead of the first one the camera advertises.
    pub fn with_profile_token(mut self, token: impl Into<String>) -> CameraResult<Self> {
        self.profile_token = Some(token.into());
        self.validate()?;
        Ok(self)
    }

    /// Sets the local RTSP-to-HTTP bridge used when the camera only offers `rtsp://`.
    pub fn with_stream_bridge(mut self, bridge: Url) -> CameraResult<Self> {
        self.stream_bridge_url = Some(bridge);
        self.validate()?;
        Ok(self)
    }

    /// Enables or disables the RTSP `OPTIONS` reachability probe.
    pub fn with_rtsp_probe(mut self, enabled: bool) -> Self {
        self.rtsp_probe = enabled;
        self
    }

    /// Validates every field, without touching the network.
    ///
    /// Credentials configured against a plain `http` device service URL are refused here
    /// unless [`OnvifConfig::allow_cleartext_credentials`] is set, because HTTP Basic sends
    /// the password in cleartext.
    pub fn validate(&self) -> CameraResult<()> {
        validate_http_url(&self.device_service_url, "device service URL")?;
        match (self.username.as_deref(), self.password.as_deref()) {
            (Some(username), Some(password)) => {
                if !is_valid_username(username) || !is_valid_credential(password) {
                    return Err(CameraError::InvalidConfig(
                        "camera credentials must be non-empty printable ASCII of at most 128 bytes, and the username may not contain ':'"
                            .to_string(),
                    ));
                }
                if self.device_service_url.scheme() == "http" && !self.allow_cleartext_credentials
                {
                    return Err(CameraError::InvalidConfig(
                        "refusing to configure HTTP Basic credentials over a plain http device service URL, because the password would travel in cleartext; use https or call OnvifConfig::with_allow_cleartext_credentials(true) to accept that risk"
                            .to_string(),
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(CameraError::InvalidConfig(
                    "camera credentials need both a username and a password".to_string(),
                ))
            }
        }
        if let Some(token) = self.profile_token.as_deref() {
            if !is_valid_token(token) {
                return Err(CameraError::InvalidConfig(
                    "the profile token must be 1 to 64 characters of [A-Za-z0-9_.-]".to_string(),
                ));
            }
        }
        if let Some(bridge) = self.stream_bridge_url.as_ref() {
            validate_bridge_url(bridge)?;
        }
        if self.request_timeout.is_zero() || self.request_timeout > MAX_REQUEST_TIMEOUT {
            return Err(CameraError::InvalidConfig(format!(
                "the request timeout must be greater than zero and at most {} seconds",
                MAX_REQUEST_TIMEOUT.as_secs()
            )));
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_SOAP_RESPONSE_BYTES {
            return Err(CameraError::InvalidConfig(format!(
                "max_response_bytes must be between 1 and {MAX_SOAP_RESPONSE_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Service addresses and profile facts discovered from one camera, cached per backend.
#[derive(Clone)]
struct DiscoveredServices {
    /// Media service address advertised by `GetCapabilities`.
    media_service_url: Url,
    /// PTZ service address, when the camera advertises one.
    ptz_service_url: Option<Url>,
    /// Token of the media profile this backend uses.
    profile_token: String,
    /// Primary video resolution of that profile.
    resolution: Resolution,
    /// Video encodings of that profile.
    codecs: Vec<String>,
    /// Whether the profile set hints at an audio output (talk-back) capability.
    two_way_audio: bool,
}

/// ONVIF camera backend.
pub struct OnvifBackend {
    /// Validated configuration, including the credentials.
    config: OnvifConfig,
    /// Egress policy enforced on every dial.
    egress: EgressPolicy,
    /// Cache of the last successful discovery.
    discovered: Mutex<Option<DiscoveredServices>>,
}

impl fmt::Debug for OnvifBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnvifBackend")
            .field("config", &self.config)
            .field("egress", &self.egress)
            .field("discovered", &self.discovered.lock().is_some())
            .finish()
    }
}

impl OnvifBackend {
    /// Creates a backend, validating the configuration first.
    ///
    /// `egress` is enforced on every HTTP and RTSP connection this backend makes. The adapter
    /// manifest's egress rule must be at least as wide as this policy and no wider than what
    /// the adapter actually needs; [`OnvifBackend::from_adapter_config`] is the way to get
    /// that right by construction.
    ///
    /// A configured stream bridge is pinned here as well as in
    /// [`OnvifBackend::stream_source`]: its host must be loopback or inside `egress`'s
    /// `LocalOnly` CIDRs, and a non-loopback bridge must use `https`.
    pub fn new(config: OnvifConfig, egress: EgressPolicy) -> CameraResult<Self> {
        config.validate()?;
        let backend = Self {
            config,
            egress,
            discovered: Mutex::new(None),
        };
        backend.validate_bridge()?;
        backend.warn_once_about_cleartext_credentials();
        Ok(backend)
    }

    /// Refuses a stream bridge this adapter must not register as a media-proxy upstream.
    ///
    /// The bridge is a separate origin from the camera, so an `http` bridge does **not**
    /// downgrade the device transport — but only a loopback bridge may be plain `http`, and
    /// the host must always be loopback or inside the declared egress CIDRs. The message
    /// names neither the host nor any CIDR.
    fn validate_bridge(&self) -> CameraResult<()> {
        let Some(bridge) = self.config.stream_bridge_url.as_ref() else {
            return Ok(());
        };
        let host = bridge.host_str().ok_or_else(|| {
            CameraError::InvalidConfig("the stream bridge URL must have a host".to_string())
        })?;
        let cidrs: &[String] = match &self.egress.rule {
            EgressRule::LocalOnly { cidrs } => cidrs.as_slice(),
            _ => &[],
        };
        let loopback = host_is_loopback(host);
        if !loopback && !host_in_cidrs(host, cidrs) {
            return Err(CameraError::InvalidConfig(
                "the stream bridge host must be loopback or inside this adapter's declared egress CIDRs"
                    .to_string(),
            ));
        }
        if !loopback && bridge.scheme() != "https" {
            return Err(CameraError::InvalidConfig(
                "a stream bridge that is not on loopback must use https".to_string(),
            ));
        }
        Ok(())
    }

    /// Logs the cleartext-credential warning exactly once, at construction.
    ///
    /// The warning used to be emitted on every request, which turned one configuration
    /// decision into a log flood that hid real failures.
    fn warn_once_about_cleartext_credentials(&self) {
        if self.config.username.is_some()
            && self.config.password.is_some()
            && self.config.device_service_url.scheme() == "http"
            && self.config.allow_cleartext_credentials
        {
            tracing::warn!(
                "this backend sends HTTP Basic credentials over a plain http device service URL because allow_cleartext_credentials is set; the password travels in cleartext"
            );
        }
    }

    /// Creates a backend whose egress policy is derived from the adapter configuration.
    ///
    /// This is the constructor to use: the policy comes from
    /// [`CameraAdapterConfig::egress_policy`], which is built from the very same CIDR list the
    /// manifest declares, so the capability-diff gate reviews exactly what this backend may
    /// dial. A backend built with [`OnvifBackend::new`] and any other policy must be a subset
    /// of the manifest rule.
    ///
    /// A backend that holds a raw Basic-auth password must also be paired with
    /// [`CameraAdapterConfig::camera_secret_handle`](crate::adapter::CameraAdapterConfig::camera_secret_handle)
    /// so the manifest declares `secret_mode: direct` (PRIMITIVES decision 6).
    pub fn from_adapter_config(
        adapter: &CameraAdapterConfig,
        onvif: OnvifConfig,
    ) -> CameraResult<Self> {
        Self::new(onvif, adapter.egress_policy())
    }

    /// Returns the configuration this backend was built with.
    pub fn config(&self) -> &OnvifConfig {
        &self.config
    }

    /// Verifies that an RTSP endpoint answers `OPTIONS` with `RTSP/1.0 200`.
    ///
    /// The exchange is bounded: the connect uses the egress-validating [`TcpConnector`] with
    /// the configured request timeout, the whole write/read is wrapped in the same timeout,
    /// and at most [`MAX_RTSP_RESPONSE_BYTES`] bytes are read. Only an `rtsp://` or
    /// `rtsps://` URL without embedded credentials and on the same host as the device service
    /// is probed; anything else fails closed. No URL ever appears in an error or a log line.
    ///
    /// `rtsps://` is probed at the plain TCP layer, exactly as specified above: an endpoint
    /// that expects a TLS handshake before RTSP will not answer, and the probe then reports
    /// `false` rather than claiming the endpoint is healthy.
    pub async fn rtsp_options_probe(&self, rtsp_url: &Url) -> CameraResult<bool> {
        if !matches!(rtsp_url.scheme(), "rtsp" | "rtsps") {
            return Err(CameraError::InvalidPayload(
                "the RTSP probe only accepts an rtsp:// or rtsps:// URL".to_string(),
            ));
        }
        if !rtsp_url.username().is_empty() || rtsp_url.password().is_some() {
            return Err(CameraError::InvalidPayload(
                "the RTSP URL must not embed credentials".to_string(),
            ));
        }
        let host = rtsp_url.host_str().ok_or_else(|| {
            CameraError::InvalidPayload("the RTSP URL has no host".to_string())
        })?;
        let device_host = self
            .config
            .device_service_url
            .host_str()
            .unwrap_or_default();
        if !host.eq_ignore_ascii_case(device_host) {
            tracing::warn!(
                "refusing to probe an RTSP endpoint on a host other than the device service host"
            );
            return Ok(false);
        }
        let port = rtsp_url
            .port()
            .unwrap_or(if rtsp_url.scheme() == "rtsps" {
                DEFAULT_RTSPS_PORT
            } else {
                DEFAULT_RTSP_PORT
            });
        let request = format!(
            "OPTIONS {} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: {USER_AGENT}\r\n\r\n",
            rtsp_url.as_str()
        );

        let connector = TcpConnector::new(socket_addr_string(host, port))
            .with_timeout(self.config.request_timeout)
            .with_egress_policy(self.egress.clone());
        let mut stream = match connector.connect().await {
            Ok(stream) => stream,
            Err(err) => {
                // An egress denial is a policy answer and must surface; anything else means
                // the endpoint did not answer, which is a closed probe. Neither names an
                // address.
                if matches!(err, totem_adapter_sdk::SdkError::EgressDenied(_)) {
                    return Err(connect_failure("the RTSP probe was refused", err));
                }
                tracing::debug!("the RTSP probe could not connect");
                return Ok(false);
            }
        };

        let exchange = async {
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(|_| ())?;
            stream.flush().await.map_err(|_| ())?;
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 1_024];
            loop {
                let read = stream.read(&mut chunk).await.map_err(|_| ())?;
                if read == 0 {
                    break;
                }
                if buf.len().saturating_add(read) > MAX_RTSP_RESPONSE_BYTES {
                    break;
                }
                buf.extend_from_slice(chunk.get(..read).unwrap_or_default());
                if buf.starts_with(b"RTSP/1.0 200") {
                    break;
                }
            }
            Ok::<bool, ()>(buf.starts_with(b"RTSP/1.0 200"))
        };

        Ok(match tokio::time::timeout(self.config.request_timeout, exchange).await {
            Ok(Ok(answered)) => answered,
            Ok(Err(())) => {
                tracing::debug!("the RTSP probe transport failed");
                false
            }
            Err(_) => {
                tracing::debug!("the RTSP probe timed out");
                false
            }
        })
    }

    /// Response body cap in force for this backend.
    fn body_cap(&self) -> usize {
        self.config
            .max_response_bytes
            .clamp(1, MAX_SOAP_RESPONSE_BYTES)
    }

    /// Runs a fresh discovery (`GetCapabilities` plus `GetProfiles`) without touching the
    /// cache.
    async fn discover(&self) -> CameraResult<DiscoveredServices> {
        let device_url = self.config.device_service_url.clone();
        let capabilities_xml = self
            .soap_post(&device_url, ACTION_CAPABILITIES, &capabilities_body())
            .await?;
        reject_soap_fault(&capabilities_xml, "GetCapabilities")?;

        let media_url = capability_xaddr(&capabilities_xml, "Media")
            .ok_or_else(|| {
                backend_error("the device did not advertise a Media service address")
            })
            .and_then(|text| {
                parse_service_url(&text, &device_url, "the Media service address")
            })?;
        let ptz_url = match capability_xaddr(&capabilities_xml, "PTZ") {
            Some(text) => Some(parse_service_url(
                &text,
                &device_url,
                "the PTZ service address",
            )?),
            None => None,
        };

        let profiles_xml = self
            .soap_post(&media_url, ACTION_PROFILES, &profiles_body())
            .await?;
        reject_soap_fault(&profiles_xml, "GetProfiles")?;

        let (profile_inner, profile_token) =
            select_profile(&profiles_xml, self.config.profile_token.as_deref())?;
        let resolution = parse_resolution(profile_inner).ok_or_else(|| {
            backend_error("the selected media profile does not state a usable Width and Height")
        })?;
        resolution.validate().map_err(|err| {
            backend_error(format!(
                "the selected media profile reported an unusable resolution: {err}"
            ))
        })?;
        let encoding = extract_element_text(profile_inner, "Encoding").ok_or_else(|| {
            backend_error("the selected media profile does not state a video Encoding")
        })?;
        // Conformant devices report "H264" and "JPEG"; the codec allowlist is lower case, so
        // the value is lower-cased before it is validated. Anything outside the allowlist is
        // still rejected.
        let codec = normalize_codec(&encoding).ok_or_else(|| {
            backend_error(
                "the selected media profile reported a video Encoding this adapter does not accept",
            )
        })?;
        let two_way_audio = contains_element(&profiles_xml, "AudioOutputConfiguration")
            || contains_element(&profiles_xml, "AudioDecoderConfiguration");

        Ok(DiscoveredServices {
            media_service_url: media_url,
            ptz_service_url: ptz_url,
            profile_token,
            resolution,
            codecs: vec![codec],
            two_way_audio,
        })
    }

    /// Returns the cached discovery, running one when nothing is cached yet.
    async fn ensure_discovered(&self) -> CameraResult<DiscoveredServices> {
        let cached = self.discovered.lock().clone();
        if let Some(services) = cached {
            return Ok(services);
        }
        let services = self.discover().await?;
        *self.discovered.lock() = Some(services.clone());
        Ok(services)
    }

    /// Builds the `Authorization: Basic` header value, when credentials are configured.
    ///
    /// Refuses to build the header when credentials are configured against a plain `http`
    /// device service URL and [`OnvifConfig::allow_cleartext_credentials`] is not set: HTTP
    /// Basic sends the password in cleartext. This is re-checked here as well as in
    /// [`OnvifConfig::validate`], because the fields are public and can be assigned directly.
    /// The cleartext warning itself is logged once, at construction
    /// ([`OnvifBackend::warn_once_about_cleartext_credentials`]), not on every request.
    fn basic_auth_header(&self) -> CameraResult<Option<String>> {
        let (Some(username), Some(password)) = (
            self.config.username.as_deref(),
            self.config.password.as_deref(),
        ) else {
            return Ok(None);
        };
        if !is_valid_username(username) || !is_valid_credential(password) {
            return Err(CameraError::InvalidConfig(
                "camera credentials must be non-empty printable ASCII of at most 128 bytes, and the username may not contain ':'"
                    .to_string(),
            ));
        }
        if self.config.device_service_url.scheme() == "http"
            && !self.config.allow_cleartext_credentials
        {
            return Err(CameraError::InvalidConfig(
                "refusing to send HTTP Basic credentials over a plain http device service URL, because the password would travel in cleartext"
                    .to_string(),
            ));
        }
        let mut raw = Vec::with_capacity(username.len().saturating_add(password.len()).saturating_add(1));
        raw.extend_from_slice(username.as_bytes());
        raw.push(b':');
        raw.extend_from_slice(password.as_bytes());
        Ok(Some(format!("Basic {}", base64_standard(&raw))))
    }

    /// Writes one SOAP 1.2 `POST` and returns the response body as text.
    ///
    /// A `401` or `403` answer is reported as [`CameraError::Unsupported`] because this
    /// adapter does not implement WS-Security `UsernameToken` digest and must not downgrade
    /// silently. Any other non-2xx answer is [`CameraError::Backend`] carrying the status
    /// only; the body is never quoted.
    async fn soap_post(&self, url: &Url, action: &str, body_xml: &str) -> CameraResult<String> {
        let envelope = build_soap_envelope(body_xml);
        if envelope.len() > MAX_SOAP_REQUEST_BYTES {
            return Err(backend_error(
                "the SOAP request this adapter would send exceeds its own size cap",
            ));
        }
        let target = request_target(url)?;
        let host = host_header(url)?;
        let authorization = self.basic_auth_header()?;

        let mut request = String::with_capacity(envelope.len().saturating_add(512));
        request.push_str("POST ");
        request.push_str(&target);
        request.push_str(" HTTP/1.1\r\nHost: ");
        request.push_str(&host);
        request.push_str("\r\nContent-Type: application/soap+xml; charset=utf-8; action=\"");
        request.push_str(action);
        request.push_str("\"\r\nContent-Length: ");
        request.push_str(&envelope.len().to_string());
        request.push_str("\r\nConnection: close\r\nUser-Agent: ");
        request.push_str(USER_AGENT);
        request.push_str("\r\n");
        if let Some(value) = authorization {
            request.push_str("Authorization: ");
            request.push_str(&value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        request.push_str(&envelope);

        let response = self.send_http(url, request.as_bytes()).await?;
        if response.status == 401 || response.status == 403 {
            return Err(CameraError::Unsupported(
                "the device refused this adapter's HTTP Basic credentials, or requires WS-Security UsernameToken digest authentication, which this adapter does not implement; refusing to downgrade"
                    .to_string(),
            ));
        }
        if !(200..300).contains(&response.status) {
            return Err(backend_error(format!(
                "the device answered {action} with HTTP status {}",
                response.status
            )));
        }
        Ok(String::from_utf8_lossy(&response.body).into_owned())
    }

    /// Dials `url` through an egress-validating SDK connector and performs one bounded
    /// HTTP/1.1 exchange.
    ///
    /// No network address ever reaches the caller: a connect or transport failure becomes the
    /// fixed phrase "the device could not be reached", and an egress refusal becomes
    /// [`CameraError::EgressDenied`] with a fixed message. The SDK's own detail, which names
    /// the host and port, is written to a debug-level log only.
    async fn send_http(&self, url: &Url, request: &[u8]) -> CameraResult<HttpResponse> {
        let scheme = url.scheme();
        if !matches!(scheme, "http" | "https") {
            return Err(CameraError::InvalidConfig(
                "the device service URL must use http or https".to_string(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(CameraError::InvalidConfig(
                "the device service URL must not embed credentials".to_string(),
            ));
        }
        let host = url.host_str().ok_or_else(|| {
            CameraError::InvalidConfig("the device service URL has no host".to_string())
        })?;
        let port = url.port_or_known_default().ok_or_else(|| {
            CameraError::InvalidConfig("the device service URL has no port".to_string()
            )
        })?;
        let addr = socket_addr_string(host, port);
        // `Url::host_str` brackets an IPv6 literal; a TLS server name must not be bracketed.
        let server_name = bare_host(host);
        let timeout = self.config.request_timeout;
        let max_body = self.body_cap();

        let attempt = async {
            if scheme == "https" {
                let connector_config = TlsConnectorConfig::new(addr, server_name)
                    .with_timeout(timeout)
                    .with_egress_policy(self.egress.clone());
                let connector = TlsConnector::new(connector_config)
                    .map_err(|err| connect_failure("could not build a TLS connector", err))?;
                let stream = connector
                    .connect()
                    .await
                    .map_err(|err| connect_failure("the TLS connect failed", err))?;
                exchange(stream, request, MAX_HTTP_HEADER_BYTES, max_body).await
            } else {
                let connector = TcpConnector::new(addr)
                    .with_timeout(timeout)
                    .with_egress_policy(self.egress.clone());
                let stream = connector
                    .connect()
                    .await
                    .map_err(|err| connect_failure("the TCP connect failed", err))?;
                exchange(stream, request, MAX_HTTP_HEADER_BYTES, max_body).await
            }
        };

        tokio::time::timeout(timeout, attempt)
            .await
            .map_err(|_| backend_error("the device did not answer within the configured request timeout"))?
    }
}

/// Maps an SDK connector failure onto an address-free [`CameraError`].
///
/// An egress denial stays distinguishable as [`CameraError::EgressDenied`] with a fixed
/// message; everything else becomes the fixed backend phrase "the device could not be
/// reached". The SDK detail, which names the host and port, is logged at debug level only, so
/// no address ever reaches `adapter.error@1` on the bus.
fn connect_failure(context: &str, err: totem_adapter_sdk::SdkError) -> CameraError {
    if matches!(err, totem_adapter_sdk::SdkError::EgressDenied(_)) {
        tracing::debug!(error = %err, "{context}: the egress policy refused the connection");
        return CameraError::EgressDenied(
            "the configured egress policy refused this connection".to_string(),
        );
    }
    tracing::debug!(error = %err, "{context}");
    backend_error("the device could not be reached")
}

#[async_trait]
impl CameraBackend for OnvifBackend {
    fn name(&self) -> &'static str {
        BACKEND_NAME
    }

    /// Returns the egress rule this backend actually enforces on every dial.
    ///
    /// [`crate::adapter::CameraAdapter::new`] intersects it with the manifest's declared rule
    /// and refuses the backend when the intersection is narrower than this rule, so a backend
    /// can never dial wider than the manifest says.
    fn egress_rule(&self) -> Option<EgressRule> {
        Some(self.egress.rule.clone())
    }

    /// Returns `true` when HTTP Basic credentials are configured, because the backend then
    /// holds raw secret material that must be declared as `secret_mode: direct`.
    fn holds_direct_secret(&self) -> bool {
        self.config.username.is_some() && self.config.password.is_some()
    }

    /// Reads the device information and the media profile, and caches the media and PTZ
    /// service addresses for [`CameraBackend::stream_source`] and [`CameraBackend::ptz`].
    ///
    /// Every answer is capped and validated; a field that cannot be determined fails the
    /// probe with a clear message instead of being guessed.
    async fn probe(&self) -> CameraResult<CameraCapabilities> {
        let device_url = self.config.device_service_url.clone();
        let info_xml = self
            .soap_post(
                &device_url,
                ACTION_DEVICE_INFORMATION,
                &device_information_body(),
            )
            .await?;
        reject_soap_fault(&info_xml, "GetDeviceInformation")?;
        let vendor = optional_label(&info_xml, "Manufacturer")?;
        let model = optional_label(&info_xml, "Model")?;

        let services = self.discover().await?;
        *self.discovered.lock() = Some(services.clone());

        let capabilities = CameraCapabilities {
            resolution: services.resolution,
            codecs: services.codecs,
            ptz: services.ptz_service_url.is_some(),
            two_way_audio: services.two_way_audio,
            vendor,
            model,
        };
        capabilities.validate().map_err(|err| {
            backend_error(format!(
                "the device reported a capability set this adapter rejects: {err}"
            ))
        })?;
        Ok(capabilities)
    }

    /// Asks the media service for a stream URI and turns it into an `http(s)` upstream.
    ///
    /// An `http(s)` answer is pinned to the device service URL before it is registered as a
    /// media-proxy upstream (see [`pin_stream_uri`]): same host, no embedded credentials and a
    /// scheme no weaker than the device URL's. Anything else is
    /// [`CameraError::SourceRejected`], so a compromised camera or a LAN man-in-the-middle
    /// cannot steer `totem-media-proxy` at another origin.
    ///
    /// An `rtsp://` answer is never returned: it is bridged through
    /// [`OnvifConfig::stream_bridge_url`] when one is configured (optionally after an RTSP
    /// `OPTIONS` probe), and reported as [`CameraError::Unsupported`] otherwise. The bridge is
    /// re-pinned here ([`OnvifBackend::validate_bridge`]) because the configuration fields are
    /// public, and a credential embedded in the bridge URL is stripped and handed to the proxy
    /// as an upstream `Authorization` header rather than being registered inside the URL.
    async fn stream_source(&self) -> CameraResult<BackendStreamSource> {
        let services = self.ensure_discovered().await?;
        let xml = self
            .soap_post(
                &services.media_service_url,
                ACTION_STREAM_URI,
                &stream_uri_body(&services.profile_token),
            )
            .await?;
        reject_soap_fault(&xml, "GetStreamUri")?;
        let uri_text = extract_element_text(&xml, "Uri")
            .ok_or_else(|| backend_error("the device did not return a stream URI"))?;
        let uri = Url::parse(&uri_text).map_err(|_| {
            backend_error("the device returned a stream URI this adapter cannot parse")
        })?;

        match uri.scheme() {
            "http" | "https" => {
                if let Err(reason) = pin_stream_uri(&uri, &self.config.device_service_url) {
                    tracing::warn!(reason, "refusing a device-supplied stream URI");
                    return Err(CameraError::SourceRejected(format!(
                        "the camera returned a stream URI this adapter refuses to register: {reason}"
                    )));
                }
                let source = BackendStreamSource::new(uri, MediaStreamKind::HttpChunked)?;
                source.validate()?;
                Ok(source)
            }
            "rtsp" | "rtsps" => {
                let Some(bridge) = self.config.stream_bridge_url.clone() else {
                    return Err(CameraError::Unsupported(
                        "the camera only offers an RTSP stream, and totem-media-proxy only pulls http(s) upstreams, so a local RTSP-to-HTTP bridge must be configured with OnvifConfig::with_stream_bridge"
                            .to_string(),
                    ));
                };
                self.validate_bridge()?;
                if self.config.rtsp_probe && !self.rtsp_options_probe(&uri).await? {
                    return Err(backend_error(
                        "the camera's RTSP endpoint did not answer OPTIONS with RTSP/1.0 200, so no stream is offered",
                    ));
                }
                let (upstream_url, credential) = split_bridge_credentials(&bridge)?;
                let mut source =
                    BackendStreamSource::new(upstream_url, MediaStreamKind::HttpChunked)?;
                if let Some(value) = credential {
                    source = source.with_upstream_header("Authorization", &value)?;
                }
                source.validate()?;
                Ok(source)
            }
            _ => Err(CameraError::Unsupported(
                "the camera offered a stream URI with a scheme this adapter cannot pull"
                    .to_string(),
            )),
        }
    }

    /// Performs one cheap liveness round trip and then returns an empty list.
    ///
    /// ONVIF analytics push is vendor-specific: it needs an event-service subscription, a
    /// pull point and vendor rule topics, none of which this adapter implements. Rather than
    /// fabricate events, a camera that must report motion, detections or a doorbell ring has
    /// to be paired with an analytics backend; the adapter then polls that backend instead.
    ///
    /// The `GetDeviceInformation` round trip (under the configured request timeout) is what
    /// makes this call fallible: a camera that stops answering produces an error here, which
    /// the adapter counts towards `availability@1` with `status: "down"`. A backend that
    /// cannot fail could never report a camera as down.
    async fn poll_events(&self) -> CameraResult<Vec<CameraEvent>> {
        let device_url = self.config.device_service_url.clone();
        let info_xml = self
            .soap_post(
                &device_url,
                ACTION_DEVICE_INFORMATION,
                &device_information_body(),
            )
            .await?;
        reject_soap_fault(&info_xml, "GetDeviceInformation")?;
        Ok(Vec::new())
    }

    /// Moves the camera head, or reports [`CameraError::Unsupported`] when the device
    /// advertises no PTZ service.
    async fn ptz(&self, command: &PtzCommand) -> CameraResult<PtzOutcome> {
        command.validate()?;
        let services = self.ensure_discovered().await?;
        let Some(ptz_url) = services.ptz_service_url.clone() else {
            return Err(CameraError::Unsupported(
                "the device did not advertise a PTZ service, so pan, tilt, zoom and presets are not available"
                    .to_string(),
            ));
        };
        let token = services.profile_token.as_str();
        let speed = match command.speed {
            Some(value) if value.is_finite() => value.clamp(0.0, 1.0),
            _ => DEFAULT_PTZ_SPEED,
        };
        let timeout = ptz_timeout(command.duration_ms);

        let (action, body) = match command.action {
            PtzAction::PanLeft => (
                ACTION_CONTINUOUS_MOVE,
                continuous_move_body(token, -speed, 0.0, 0.0, timeout.as_deref()),
            ),
            PtzAction::PanRight => (
                ACTION_CONTINUOUS_MOVE,
                continuous_move_body(token, speed, 0.0, 0.0, timeout.as_deref()),
            ),
            PtzAction::TiltUp => (
                ACTION_CONTINUOUS_MOVE,
                continuous_move_body(token, 0.0, speed, 0.0, timeout.as_deref()),
            ),
            PtzAction::TiltDown => (
                ACTION_CONTINUOUS_MOVE,
                continuous_move_body(token, 0.0, -speed, 0.0, timeout.as_deref()),
            ),
            PtzAction::ZoomIn => (
                ACTION_CONTINUOUS_MOVE,
                continuous_move_body(token, 0.0, 0.0, speed, timeout.as_deref()),
            ),
            PtzAction::ZoomOut => (
                ACTION_CONTINUOUS_MOVE,
                continuous_move_body(token, 0.0, 0.0, -speed, timeout.as_deref()),
            ),
            PtzAction::Stop => (ACTION_STOP, stop_body(token)),
            PtzAction::Preset => {
                let preset = command.preset.as_deref().ok_or_else(|| {
                    CameraError::InvalidPayload("a preset move needs a preset token".to_string())
                })?;
                if !is_valid_token(preset) {
                    return Err(CameraError::InvalidPayload(
                        "the preset token must be 1 to 64 characters of [A-Za-z0-9_.-]"
                            .to_string(),
                    ));
                }
                (ACTION_GOTO_PRESET, goto_preset_body(token, preset))
            }
        };

        let xml = self.soap_post(&ptz_url, action, &body).await?;
        reject_soap_fault(&xml, "the PTZ request")?;
        Ok(PtzOutcome {
            applied_at: Utc::now(),
        })
    }
}

/// Escapes the five XML predefined characters (`&`, `<`, `>`, `"` and `'`).
///
/// Callers validate length and character set first; this helper only escapes.
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Wraps `body_xml` in a minimal SOAP 1.2 envelope using this crate's own prefixes.
///
/// The envelope namespace is the SOAP 1.2 one; no other header is added, because this
/// adapter authenticates with HTTP Basic rather than WS-Security.
pub fn build_soap_envelope(body_xml: &str) -> String {
    let mut out = String::with_capacity(body_xml.len().saturating_add(192));
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    out.push_str("<s:Envelope xmlns:s=\"");
    out.push_str(NS_SOAP);
    out.push_str("\"><s:Body>");
    out.push_str(body_xml);
    out.push_str("</s:Body></s:Envelope>");
    out
}

/// Returns the text of the first element with local name `local_name`, if any.
///
/// The search is namespace-prefix agnostic and case sensitive. Child elements inside the
/// match are stripped, XML entities are decoded, control characters are removed, the result
/// is trimmed and capped at [`MAX_PARSED_TEXT_LEN`] characters. A self-closing element, an
/// unterminated element or an element with no text yields `None`.
///
/// This is a deliberately small reader, not a general XML parser: CDATA sections and
/// comments are skipped, and an attribute value containing `>` is not understood.
pub fn extract_element_text(xml: &str, local_name: &str) -> Option<String> {
    let span = find_element(xml, local_name, 0)?;
    if span.self_closing {
        return None;
    }
    let inner = xml.get(span.inner_start..span.inner_end)?;
    let value = clean_text(&strip_tags(inner));
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Returns the text of up to [`MAX_ELEMENT_MATCHES`] elements with local name `local_name`.
///
/// Each entry is cleaned exactly like [`extract_element_text`]; empty entries are dropped.
pub fn extract_all_element_text(xml: &str, local_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while out.len() < MAX_ELEMENT_MATCHES {
        let Some(span) = find_element(xml, local_name, cursor) else {
            break;
        };
        cursor = span.outer_end;
        if span.self_closing {
            continue;
        }
        let Some(inner) = xml.get(span.inner_start..span.inner_end) else {
            continue;
        };
        let value = clean_text(&strip_tags(inner));
        if !value.is_empty() {
            out.push(value);
        }
    }
    out
}

/// Returns the value of `attribute` on the first element with local name `local_name`.
///
/// The value is decoded, cleaned and capped exactly like [`extract_element_text`].
pub fn extract_element_attribute(xml: &str, local_name: &str, attribute: &str) -> Option<String> {
    let span = find_element(xml, local_name, 0)?;
    let start_tag = xml.get(span.start..span.inner_start)?;
    let raw = attribute_value(start_tag, attribute)?;
    let value = clean_text(&raw);
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Parses a resolution from `"1920x1080"` (either letter case) or from XML text that
/// contains a `Width` and a `Height` element.
///
/// Anything else, including a number too large for `u32`, yields `None`.
pub fn parse_resolution(text: &str) -> Option<Resolution> {
    let trimmed = text.trim();
    if !trimmed.contains('<') {
        if let Some((width, height)) = trimmed.split_once(['x', 'X']) {
            let width = width.trim().parse::<u32>().ok()?;
            let height = height.trim().parse::<u32>().ok()?;
            return Some(Resolution { width, height });
        }
    }
    let width = extract_element_text(text, "Width")?;
    let height = extract_element_text(text, "Height")?;
    Some(Resolution {
        width: width.trim().parse::<u32>().ok()?,
        height: height.trim().parse::<u32>().ok()?,
    })
}

/// A parsed HTTP/1.1 response: the status and the decoded body.
struct HttpResponse {
    /// Status code from the status line.
    status: u16,
    /// Decoded, capped response body.
    body: Vec<u8>,
}

/// Writes `request`, reads the response and parses it.
///
/// Reading stops as soon as the message is complete: once the header block plus the declared
/// `Content-Length` bytes have arrived, or once a chunked body carries its terminating zero
/// chunk. A device that ignores `Connection: close` and keeps the socket open therefore no
/// longer costs the caller the whole request timeout, and a camera that answers but never
/// closes is not reported as unavailable. A response that declares neither a length nor
/// chunked framing is still read to end-of-stream, and every case stays bounded by
/// `max_header_bytes + max_body_bytes` and by the caller's timeout.
async fn exchange<S: AsyncStream>(
    mut stream: S,
    request: &[u8],
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> CameraResult<HttpResponse> {
    stream
        .write_all(request)
        .await
        .map_err(|_| backend_error("the request to the device could not be written"))?;
    stream
        .flush()
        .await
        .map_err(|_| backend_error("the request to the device could not be flushed"))?;

    let cap = max_header_bytes.saturating_add(max_body_bytes);
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4_096];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| backend_error("the device response could not be read"))?;
        if read == 0 {
            break;
        }
        if buf.len().saturating_add(read) > cap {
            return Err(backend_error(
                "the device response exceeded the configured size cap",
            ));
        }
        buf.extend_from_slice(chunk.get(..read).unwrap_or_default());
        if response_is_complete(&buf, max_header_bytes, max_body_bytes) {
            break;
        }
    }
    parse_http_response(&buf, max_header_bytes, max_body_bytes)
}

/// Returns `true` once `raw` holds a complete HTTP response, so reading may stop.
///
/// A response whose framing is neither `Content-Length` nor chunked has no detectable end, so
/// it is never reported complete and is read to end-of-stream instead.
fn response_is_complete(raw: &[u8], max_header_bytes: usize, max_body_bytes: usize) -> bool {
    let Some(split) = find_header_end(raw, max_header_bytes) else {
        return false;
    };
    let Some(header_bytes) = raw.get(..split) else {
        return false;
    };
    let header_text = String::from_utf8_lossy(header_bytes);
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in header_text.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => content_length = value.trim().parse::<usize>().ok(),
            "transfer-encoding" => {
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }
    let Some(body_raw) = raw.get(split.saturating_add(4)..) else {
        return false;
    };
    if chunked {
        // A chunked body is complete exactly when it decodes, which requires the terminating
        // zero chunk. An over-long body fails the cap check and is left to the size-cap error.
        return decode_chunked(body_raw, max_body_bytes).is_ok();
    }
    match content_length {
        Some(length) => body_raw.len() >= length,
        None => false,
    }
}

/// Parses a complete HTTP/1.1 response, capping headers, body and chunk count.
fn parse_http_response(
    raw: &[u8],
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> CameraResult<HttpResponse> {
    let Some(split) = find_header_end(raw, max_header_bytes) else {
        return Err(backend_error(
            "the device response had no complete HTTP header block within the header cap",
        ));
    };
    let header_bytes = raw
        .get(..split)
        .ok_or_else(|| backend_error("the device response had a malformed header block"))?;
    let header_text = String::from_utf8_lossy(header_bytes);
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| backend_error("the device response had no status line"))?;
    let status = parse_status_line(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => content_length = value.parse::<usize>().ok(),
            "transfer-encoding" => {
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }

    let body_raw = raw
        .get(split.saturating_add(4)..)
        .ok_or_else(|| backend_error("the device response had a malformed body"))?;
    let body = if chunked {
        decode_chunked(body_raw, max_body_bytes)?
    } else if let Some(length) = content_length {
        if length > max_body_bytes {
            return Err(backend_error(
                "the device response body exceeded the configured size cap",
            ));
        }
        if body_raw.len() < length {
            return Err(backend_error(
                "the device closed the connection before the declared body length",
            ));
        }
        body_raw
            .get(..length)
            .ok_or_else(|| backend_error("the device response had a malformed body"))?
            .to_vec()
    } else {
        if body_raw.len() > max_body_bytes {
            return Err(backend_error(
                "the device response body exceeded the configured size cap",
            ));
        }
        body_raw.to_vec()
    };

    Ok(HttpResponse { status, body })
}

/// Returns the offset of the `\r\n\r\n` that ends the header block, within the header cap.
fn find_header_end(raw: &[u8], max_header_bytes: usize) -> Option<usize> {
    let limit = raw.len().min(max_header_bytes);
    raw.get(..limit)?
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
}

/// Parses `HTTP/1.x <code> ...` into the status code.
fn parse_status_line(line: &str) -> CameraResult<u16> {
    let mut parts = line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| backend_error("the device response had an empty status line"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(backend_error("the device response was not HTTP/1.x"));
    }
    let code = parts
        .next()
        .ok_or_else(|| backend_error("the device response had no status code"))?;
    code.parse::<u16>()
        .map_err(|_| backend_error("the device response had an unparseable status code"))
}

/// Decodes a `Transfer-Encoding: chunked` body, capping total size and chunk count.
fn decode_chunked(raw: &[u8], max_bytes: usize) -> CameraResult<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut cursor = 0usize;
    let mut chunks = 0usize;
    loop {
        chunks = chunks.saturating_add(1);
        if chunks > MAX_HTTP_CHUNKS {
            return Err(backend_error(
                "the chunked device response exceeded the chunk count cap",
            ));
        }
        let rest = raw
            .get(cursor..)
            .ok_or_else(|| backend_error("the device response had a truncated chunked body"))?;
        let Some(line_end) = find_crlf(rest) else {
            return Err(backend_error(
                "the device response had a truncated chunked body",
            ));
        };
        let size_line = rest
            .get(..line_end)
            .ok_or_else(|| backend_error("the device response had a malformed chunk header"))?;
        let size_text = String::from_utf8_lossy(size_line);
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| {
            backend_error("the device response had an unparseable chunk size")
        })?;
        cursor = cursor.saturating_add(line_end).saturating_add(2);
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err(backend_error(
                "the chunked device response exceeded the configured size cap",
            ));
        }
        let data = raw
            .get(cursor..cursor.saturating_add(size))
            .ok_or_else(|| backend_error("the device response had a truncated chunked body"))?;
        out.extend_from_slice(data);
        cursor = cursor.saturating_add(size).saturating_add(2);
    }
    Ok(out)
}

/// Returns the offset of the first `\r\n`.
fn find_crlf(haystack: &[u8]) -> Option<usize> {
    haystack
        .windows(2)
        .position(|window| window == b"\r\n")
}

/// Byte offsets of one element found by [`find_element`].
struct ElementSpan {
    /// Offset of the `<` that opens the element.
    start: usize,
    /// Offset just past the opening tag.
    inner_start: usize,
    /// Offset of the `<` of the matching closing tag (equal to `inner_start` when the
    /// element is self-closing).
    inner_end: usize,
    /// Offset just past the closing tag, or past the self-closing tag.
    outer_end: usize,
    /// Whether the element was written as `<Name/>`.
    self_closing: bool,
}

/// One XML tag seen by [`next_tag`].
struct Tag {
    /// Offset of the `<`.
    start: usize,
    /// Offset just past the `>`.
    end: usize,
    /// Local name, with any namespace prefix removed.
    local_name: String,
    /// Whether this is a closing tag.
    closing: bool,
    /// Whether this is a self-closing tag.
    self_closing: bool,
}

/// Returns the next tag at or after `from`, skipping comments, processing instructions and
/// CDATA sections.
fn next_tag(xml: &str, from: usize) -> Option<Tag> {
    let mut cursor = from;
    loop {
        let rest = xml.get(cursor..)?;
        let offset = rest.find('<')?;
        let start = cursor.saturating_add(offset);
        let after = start.saturating_add(1);
        let tail = xml.get(after..)?;
        if tail.starts_with("!--") {
            let end = tail.find("-->")?;
            cursor = after.saturating_add(end).saturating_add(3);
            continue;
        }
        if tail.starts_with('?') {
            let end = tail.find("?>")?;
            cursor = after.saturating_add(end).saturating_add(2);
            continue;
        }
        if tail.starts_with("![CDATA[") {
            let end = tail.find("]]>")?;
            cursor = after.saturating_add(end).saturating_add(3);
            continue;
        }
        let gt = tail.find('>')?;
        let end = after.saturating_add(gt).saturating_add(1);
        let raw = xml.get(after..after.saturating_add(gt))?;
        let closing = raw.starts_with('/');
        let body = if closing {
            raw.get(1..).unwrap_or_default()
        } else {
            raw
        };
        let self_closing = body.trim_end().ends_with('/');
        let name_part = body
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim_end_matches('/');
        let local_name = name_part.rsplit(':').next().unwrap_or_default().to_string();
        return Some(Tag {
            start,
            end,
            local_name,
            closing,
            self_closing,
        });
    }
}

/// Finds the first element with local name `local_name` at or after `from`, counting nested
/// elements of the same name so the matching closing tag is the right one.
fn find_element(xml: &str, local_name: &str, from: usize) -> Option<ElementSpan> {
    let mut cursor = from;
    loop {
        let tag = next_tag(xml, cursor)?;
        cursor = tag.end;
        if tag.closing || tag.local_name != local_name {
            continue;
        }
        if tag.self_closing {
            return Some(ElementSpan {
                start: tag.start,
                inner_start: tag.end,
                inner_end: tag.end,
                outer_end: tag.end,
                self_closing: true,
            });
        }
        let mut depth = 1usize;
        let mut inner_end = None;
        while let Some(next) = next_tag(xml, cursor) {
            cursor = next.end;
            if next.local_name != local_name {
                continue;
            }
            if next.closing {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    inner_end = Some(next.start);
                    break;
                }
            } else if !next.self_closing {
                depth = depth.saturating_add(1);
            }
        }
        let inner_end = inner_end?;
        return Some(ElementSpan {
            start: tag.start,
            inner_start: tag.end,
            inner_end,
            outer_end: cursor,
            self_closing: false,
        });
    }
}

/// Returns `true` when an element with local name `local_name` exists.
fn contains_element(xml: &str, local_name: &str) -> bool {
    find_element(xml, local_name, 0).is_some()
}

/// Removes everything between `<` and `>`, leaving text content only.
fn strip_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut depth = 0usize;
    for ch in text.chars() {
        match ch {
            '<' => depth = depth.saturating_add(1),
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Decodes XML entities, then trims, strips control characters and caps the result.
fn clean_text(raw: &str) -> String {
    let bounded: String = raw.chars().take(MAX_UNESCAPE_INPUT_CHARS).collect();
    sanitize_text(&xml_unescape(&bounded))
}

/// Trims, strips control characters and caps text at [`MAX_PARSED_TEXT_LEN`] characters.
fn sanitize_text(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control() {
            continue;
        }
        if out.chars().count() >= MAX_PARSED_TEXT_LEN {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

/// Decodes the five predefined XML entities and numeric character references.
fn xml_unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(position) = rest.find('&') {
        out.push_str(rest.get(..position).unwrap_or_default());
        let tail = rest.get(position..).unwrap_or_default();
        let Some(end) = tail.find(';') else {
            out.push('&');
            rest = tail.get(1..).unwrap_or_default();
            continue;
        };
        let entity = tail.get(1..end).unwrap_or_default();
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let parsed = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(decimal) = entity.strip_prefix('#') {
                    decimal.parse::<u32>().ok()
                } else {
                    None
                };
                match parsed.and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
            }
        }
        rest = tail.get(end.saturating_add(1)..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// Returns the raw value of `attribute` inside one start tag's text.
fn attribute_value(tag_text: &str, attribute: &str) -> Option<String> {
    if attribute.is_empty() {
        return None;
    }
    let mut cursor = 0usize;
    while let Some(found) = tag_text
        .get(cursor..)
        .and_then(|rest| rest.find(attribute))
    {
        let at = cursor.saturating_add(found);
        let before_ok = tag_text
            .get(..at)
            .and_then(|prefix| prefix.chars().next_back())
            .is_none_or(|ch| ch.is_whitespace() || ch == '<' || ch == '/');
        let after = tag_text.get(at.saturating_add(attribute.len())..).unwrap_or_default();
        let trimmed = after.trim_start();
        if before_ok && trimmed.starts_with('=') {
            let value_part = trimmed.get(1..).unwrap_or_default().trim_start();
            let quote = value_part.chars().next()?;
            if quote == '"' || quote == '\'' {
                let rest = value_part.get(1..).unwrap_or_default();
                let end = rest.find(quote)?;
                return Some(rest.get(..end).unwrap_or_default().to_string());
            }
        }
        cursor = at.saturating_add(attribute.len());
    }
    None
}

/// Encodes bytes with the standard base64 alphabet and `=` padding (RFC 4648).
fn base64_standard(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for triple in input.chunks(3) {
        let first = u32::from(triple.first().copied().unwrap_or_default());
        let second = u32::from(triple.get(1).copied().unwrap_or_default());
        let third = u32::from(triple.get(2).copied().unwrap_or_default());
        let packed = (first << 16) | (second << 8) | third;
        let mut indices = [
            (packed >> 18) & 0x3f,
            (packed >> 12) & 0x3f,
            (packed >> 6) & 0x3f,
            packed & 0x3f,
        ];
        let padding = 3usize.saturating_sub(triple.len());
        for slot in indices.iter_mut().rev().take(padding) {
            *slot = 64;
        }
        for index in indices {
            if index == 64 {
                out.push('=');
            } else if let Some(&byte) = ALPHABET.get(index as usize) {
                out.push(char::from(byte));
            }
        }
    }
    out
}

/// Builds the `GetDeviceInformation` request body.
fn device_information_body() -> String {
    format!("<tds:GetDeviceInformation xmlns:tds=\"{NS_DEVICE}\"/>")
}

/// Builds the `GetCapabilities` request body asking for every category.
fn capabilities_body() -> String {
    format!(
        "<tds:GetCapabilities xmlns:tds=\"{NS_DEVICE}\"><tds:Category>All</tds:Category></tds:GetCapabilities>"
    )
}

/// Builds the `GetProfiles` request body.
fn profiles_body() -> String {
    format!("<trt:GetProfiles xmlns:trt=\"{NS_MEDIA}\"/>")
}

/// Builds the `GetStreamUri` request body for an RTP-unicast RTSP stream.
fn stream_uri_body(profile_token: &str) -> String {
    format!(
        "<trt:GetStreamUri xmlns:trt=\"{NS_MEDIA}\"><trt:StreamSetup><tt:Stream xmlns:tt=\"{NS_SCHEMA}\">RTP-Unicast</tt:Stream><tt:Transport xmlns:tt=\"{NS_SCHEMA}\"><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup><trt:ProfileToken>{token}</trt:ProfileToken></trt:GetStreamUri>",
        token = xml_escape(profile_token)
    )
}

/// Builds the PTZ `ContinuousMove` body for a velocity vector and optional timeout.
fn continuous_move_body(
    profile_token: &str,
    pan: f64,
    tilt: f64,
    zoom: f64,
    timeout: Option<&str>,
) -> String {
    let timeout_xml = match timeout {
        Some(value) => format!("<tptz:Timeout>{value}</tptz:Timeout>"),
        None => String::new(),
    };
    format!(
        "<tptz:ContinuousMove xmlns:tptz=\"{NS_PTZ}\"><tptz:ProfileToken>{token}</tptz:ProfileToken><tptz:Velocity><tt:PanTilt xmlns:tt=\"{NS_SCHEMA}\" x=\"{pan}\" y=\"{tilt}\"/><tt:Zoom xmlns:tt=\"{NS_SCHEMA}\" x=\"{zoom}\"/></tptz:Velocity>{timeout_xml}</tptz:ContinuousMove>",
        token = xml_escape(profile_token),
        pan = format_velocity(pan),
        tilt = format_velocity(tilt),
        zoom = format_velocity(zoom),
    )
}

/// Builds the PTZ `Stop` body, stopping both pan/tilt and zoom.
fn stop_body(profile_token: &str) -> String {
    format!(
        "<tptz:Stop xmlns:tptz=\"{NS_PTZ}\"><tptz:ProfileToken>{token}</tptz:ProfileToken><tptz:PanTilt>true</tptz:PanTilt><tptz:Zoom>true</tptz:Zoom></tptz:Stop>",
        token = xml_escape(profile_token)
    )
}

/// Builds the PTZ `GotoPreset` body.
fn goto_preset_body(profile_token: &str, preset_token: &str) -> String {
    format!(
        "<tptz:GotoPreset xmlns:tptz=\"{NS_PTZ}\"><tptz:ProfileToken>{token}</tptz:ProfileToken><tptz:PresetToken>{preset}</tptz:PresetToken></tptz:GotoPreset>",
        token = xml_escape(profile_token),
        preset = xml_escape(preset_token),
    )
}

/// Formats a PTZ velocity component in the `-1.0..=1.0` range.
fn format_velocity(value: f64) -> String {
    if !value.is_finite() || value == 0.0 {
        return "0".to_string();
    }
    format!("{value:.3}")
}

/// Turns an optional move duration into an `xs:duration` timeout, capped and rounded up to
/// whole seconds.
fn ptz_timeout(duration_ms: Option<u64>) -> Option<String> {
    let millis = duration_ms?;
    if millis == 0 {
        return None;
    }
    let capped = millis.min(MAX_PTZ_TIMEOUT_MS);
    let seconds = capped.div_ceil(1_000).max(1);
    Some(format!("PT{seconds}S"))
}

/// Returns the `XAddr` advertised for one capability category.
fn capability_xaddr(xml: &str, service: &str) -> Option<String> {
    let capabilities = find_element(xml, "Capabilities", 0)?;
    let inner = xml.get(capabilities.inner_start..capabilities.inner_end)?;
    let service_span = find_element(inner, service, 0)?;
    let service_inner = inner.get(service_span.inner_start..service_span.inner_end)?;
    extract_element_text(service_inner, "XAddr")
}

/// Lower-cases a camera-reported encoding name and returns it when it is inside the codec
/// allowlist.
///
/// Real ONVIF devices report `H264` and `JPEG`; the allowlist is lower case, so the value is
/// lower-cased first. Anything still outside the allowlist — an empty string, a name with a
/// separator, an over-long name — yields `None` and is rejected.
pub fn normalize_codec(raw: &str) -> Option<String> {
    let lowered = raw.to_ascii_lowercase();
    if is_valid_codec(&lowered) {
        Some(lowered)
    } else {
        None
    }
}

/// Parses and validates a service address advertised by the device.
///
/// The address must be `http`/`https`, must carry no embedded credentials, must be on the same
/// host as the configured device service URL (compared case-insensitively) and must use
/// **exactly** that URL's scheme, so a device can never downgrade `https` to `http` and this
/// adapter never silently downgrades either.
///
/// The **port is deliberately not pinned**: real ONVIF devices advertise a different media or
/// PTZ port on the same host, so pinning it would break conformant cameras. The consequence is
/// that an advertised address may send this adapter's Basic credential to a different port on
/// the same host, which is why credentials over `http` are refused unless
/// [`OnvifConfig::allow_cleartext_credentials`] is set.
fn parse_service_url(text: &str, device_url: &Url, what: &str) -> CameraResult<Url> {
    let url = Url::parse(text)
        .map_err(|_| backend_error(format!("{what} advertised by the device is not a URL")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(backend_error(format!(
            "{what} advertised by the device is not an http(s) URL"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| backend_error(format!("{what} advertised by the device has no host")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(backend_error(format!(
            "{what} advertised by the device embeds credentials"
        )));
    }
    let device_host = device_url.host_str().unwrap_or_default();
    if !host.eq_ignore_ascii_case(device_host) {
        return Err(backend_error(format!(
            "{what} advertised by the device points at a different host than the device service, so this adapter refuses to follow it"
        )));
    }
    if url.scheme() != device_url.scheme() {
        return Err(backend_error(format!(
            "{what} advertised by the device uses a different scheme than the device service URL, and this adapter never downgrades or changes scheme on a device's say-so"
        )));
    }
    Ok(url)
}

/// Pins a device-supplied `http(s)` stream URI before it becomes a media-proxy upstream.
///
/// Same rules as [`parse_service_url`] — `http(s)` only, no embedded credentials, same host as
/// the configured device service URL (case-insensitive) — except that the scheme only has to be
/// **no weaker** than the device URL's, so an `https` device can never hand back an `http`
/// stream URI while an `http` device may hand back an `https` one. The port is not pinned, for
/// the reason given on [`parse_service_url`].
///
/// The reason is returned rather than an error so each caller can map it onto its own variant;
/// the caller turns any refusal into [`CameraError::SourceRejected`].
fn pin_stream_uri(uri: &Url, device_url: &Url) -> Result<(), &'static str> {
    if !matches!(uri.scheme(), "http" | "https") {
        return Err("the stream URI is not an http(s) URL");
    }
    if !uri.username().is_empty() || uri.password().is_some() {
        return Err("the stream URI embeds credentials");
    }
    let Some(host) = uri.host_str() else {
        return Err("the stream URI has no host");
    };
    let device_host = device_url.host_str().unwrap_or_default();
    if !host.eq_ignore_ascii_case(device_host) {
        return Err(
            "the stream URI points at a different host than the device service, so this adapter refuses to register it as a media proxy upstream",
        );
    }
    if scheme_rank(uri.scheme()) < scheme_rank(device_url.scheme()) {
        return Err("the stream URI downgrades the device service scheme, so this adapter refuses to register it as a media proxy upstream");
    }
    Ok(())
}

/// Ranks a URL scheme by transport strength; an unknown scheme ranks lowest.
fn scheme_rank(scheme: &str) -> u8 {
    match scheme {
        "https" => 2,
        "http" => 1,
        _ => 0,
    }
}

/// Selects the media profile to use and returns its inner XML and token.
fn select_profile<'a>(
    xml: &'a str,
    wanted: Option<&str>,
) -> CameraResult<(&'a str, String)> {
    let mut cursor = 0usize;
    let mut scanned = 0usize;
    let mut found: Option<(&'a str, Option<String>)> = None;
    while let Some(span) = find_element(xml, "Profiles", cursor) {
        scanned = scanned.saturating_add(1);
        if scanned > MAX_ELEMENT_MATCHES {
            break;
        }
        cursor = span.outer_end;
        let start_tag = xml.get(span.start..span.inner_start).unwrap_or_default();
        let token = attribute_value(start_tag, "token").map(|raw| clean_text(&raw));
        let inner = xml.get(span.inner_start..span.inner_end).unwrap_or_default();
        if let Some(wanted_token) = wanted {
            if token.as_deref() != Some(wanted_token) {
                continue;
            }
        }
        found = Some((inner, token));
        break;
    }

    let (inner, token) = found.ok_or_else(|| {
        backend_error(match wanted {
            Some(_) => "the configured profile token was not advertised by the device",
            None => "the device returned no media profiles",
        })
    })?;
    let token = token.ok_or_else(|| {
        backend_error("the selected media profile carries no token attribute")
    })?;
    if !is_valid_token(&token) {
        return Err(backend_error(
            "the selected media profile reported a token this adapter does not accept",
        ));
    }
    Ok((inner, token))
}

/// Returns an optional vendor or model string, rejecting one this adapter cannot accept.
fn optional_label(xml: &str, element: &str) -> CameraResult<Option<String>> {
    let Some(value) = extract_element_text(xml, element) else {
        return Ok(None);
    };
    if !is_valid_label(&value) {
        return Err(backend_error(format!(
            "the device reported a {element} value this adapter does not accept"
        )));
    }
    Ok(Some(value))
}

/// Fails when the answer carries a SOAP `Fault`; the fault body is never quoted.
fn reject_soap_fault(xml: &str, operation: &str) -> CameraResult<()> {
    if contains_element(xml, "Fault") {
        return Err(backend_error(format!(
            "the device answered {operation} with a SOAP Fault"
        )));
    }
    Ok(())
}

/// Validates that a URL is `http(s)`, has a host and carries no credentials.
fn validate_http_url(url: &Url, what: &str) -> CameraResult<()> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(CameraError::InvalidConfig(format!(
            "the {what} must use http or https"
        )));
    }
    if url.host_str().is_none() {
        return Err(CameraError::InvalidConfig(format!(
            "the {what} must have a host"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CameraError::InvalidConfig(format!(
            "the {what} must not embed credentials"
        )));
    }
    Ok(())
}

/// Validates a configured stream bridge URL's shape, without touching the network.
///
/// A bridge becomes a `totem-media-proxy` upstream, so it may not carry a query string (where
/// a credential could hide) or a fragment. Embedded userinfo **is** accepted here and is
/// stripped into an upstream header by [`split_bridge_credentials`]; the host itself is pinned
/// against the egress policy in [`OnvifBackend::validate_bridge`].
fn validate_bridge_url(url: &Url) -> CameraResult<()> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(CameraError::InvalidConfig(
            "the stream bridge URL must use http or https".to_string(),
        ));
    }
    if url.host_str().is_none() {
        return Err(CameraError::InvalidConfig(
            "the stream bridge URL must have a host".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(CameraError::InvalidConfig(
            "the stream bridge URL must not carry a query string or a fragment".to_string(),
        ));
    }
    let username = url.username();
    if !username.is_empty() && !is_valid_username(username) {
        return Err(CameraError::InvalidConfig(
            "the stream bridge credential must be printable ASCII of at most 128 bytes, and the username may not contain ':'"
                .to_string(),
        ));
    }
    if let Some(password) = url.password() {
        if !is_valid_credential(password) {
            return Err(CameraError::InvalidConfig(
                "the stream bridge credential must be printable ASCII of at most 128 bytes"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

/// Splits a bridge URL into a credential-free upstream URL and an optional `Authorization`
/// header value.
///
/// The registered upstream must never carry a credential in its URL (invariant 11), so a
/// `user:password` pair in the bridge URL becomes an upstream-only `Authorization: Basic`
/// header instead. Neither value is echoed in an error.
fn split_bridge_credentials(bridge: &Url) -> CameraResult<(Url, Option<String>)> {
    let username = bridge.username().to_string();
    let password = bridge.password().map(str::to_string);
    if username.is_empty() && password.is_none() {
        return Ok((bridge.clone(), None));
    }
    let password = password.unwrap_or_default();
    if !is_valid_username(&username) || !is_valid_credential(&password) {
        return Err(CameraError::InvalidConfig(
            "the stream bridge credential must be printable ASCII of at most 128 bytes, and the username may not contain ':'"
                .to_string(),
        ));
    }
    let mut clean = bridge.clone();
    clean
        .set_username("")
        .map_err(|_| CameraError::InvalidConfig("the stream bridge URL could not be rewritten without its credential".to_string()))?;
    clean
        .set_password(None)
        .map_err(|_| CameraError::InvalidConfig("the stream bridge URL could not be rewritten without its credential".to_string()))?;
    let mut raw = Vec::with_capacity(username.len().saturating_add(password.len()).saturating_add(1));
    raw.extend_from_slice(username.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(password.as_bytes());
    Ok((clean, Some(format!("Basic {}", base64_standard(&raw)))))
}

/// Returns `true` when `host` is `localhost` or a loopback IP literal.
fn host_is_loopback(host: &str) -> bool {
    let bare = bare_host(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|address| address.is_loopback())
}

/// Returns `true` when `host` is an IP literal inside one of `cidrs`.
///
/// A host that is not an IP literal is refused: this backend never resolves a bridge name, so
/// a name could only be checked by guessing which address it would resolve to.
fn host_in_cidrs(host: &str, cidrs: &[String]) -> bool {
    let Ok(address) = bare_host(host).parse::<IpAddr>() else {
        return false;
    };
    cidrs.iter().any(|cidr| ip_in_cidr(address, cidr))
}

/// Returns `true` when `address` falls inside the CIDR block `cidr` (`"addr/prefix"`).
///
/// An unparseable block, a prefix wider than the address family, or a v4/v6 mismatch is
/// `false`: an unusable rule never widens anything.
fn ip_in_cidr(address: IpAddr, cidr: &str) -> bool {
    let Some((network_text, prefix_text)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(network) = network_text.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_text.parse::<u8>() else {
        return false;
    };
    match (address, network) {
        (IpAddr::V4(address), IpAddr::V4(network)) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
            (u32::from(address) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(address), IpAddr::V6(network)) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 { 0u128 } else { u128::MAX << (128 - prefix) };
            (u128::from(address) & mask) == (u128::from(network) & mask)
        }
        _ => false,
    }
}

/// Returns `true` for a token of 1 to [`MAX_TOKEN_LEN`] characters of `[A-Za-z0-9_.-]`.
fn is_valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TOKEN_LEN
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

/// Returns `true` for a credential of 1 to [`MAX_CREDENTIAL_LEN`] printable ASCII bytes.
fn is_valid_credential(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CREDENTIAL_LEN
        && value.chars().all(|ch| (' '..='~').contains(&ch))
}

/// Returns `true` for a credential that is also usable as an HTTP Basic userid.
fn is_valid_username(value: &str) -> bool {
    is_valid_credential(value) && !value.contains(':')
}

/// Formats `host:port`, bracketing an IPv6 literal.
///
/// [`Url::host_str`] already brackets an IPv6 literal, so any brackets are stripped before
/// deciding whether the host needs them again — otherwise an IPv6 camera would produce
/// `[[2001:db8::1]]:80`.
fn socket_addr_string(host: &str, port: u16) -> String {
    let bare = bare_host(host);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

/// Returns `host` without the brackets [`Url::host_str`] puts around an IPv6 literal.
fn bare_host(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

/// Returns the request target (path plus query) for an HTTP request line.
fn request_target(url: &Url) -> CameraResult<String> {
    let mut target = url.path().to_string();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    if target.is_empty() {
        target.push('/');
    }
    if target.len() > MAX_REQUEST_TARGET_LEN
        || target.chars().any(|ch| ch.is_control() || ch == ' ')
    {
        return Err(backend_error(
            "the device service URL path is not a usable HTTP request target",
        ));
    }
    Ok(target)
}

/// Returns the `Host` header value for a URL.
fn host_header(url: &Url) -> CameraResult<String> {
    let host = url.host_str().ok_or_else(|| {
        CameraError::InvalidConfig("the device service URL has no host".to_string())
    })?;
    if host.chars().any(|ch| ch.is_control() || ch == ' ') {
        return Err(CameraError::InvalidConfig(
            "the device service URL host is not usable in an HTTP header".to_string(),
        ));
    }
    // `Url::host_str` already brackets an IPv6 literal, so strip any brackets before
    // deciding whether the host needs them again.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() {
        return Err(CameraError::InvalidConfig(
            "the device service URL host is empty".to_string(),
        ));
    }
    let host = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    };
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Builds a [`CameraError::Backend`] for this backend.
fn backend_error(message: impl Into<String>) -> CameraError {
    CameraError::Backend {
        backend: BACKEND_NAME.to_string(),
        message: message.into(),
    }
}

/// Test-only SOAP fixtures.
///
/// These strings exist so this module's own unit tests can parse realistic device answers.
/// They are compiled only under `#[cfg(test)]`, are not part of the crate's public surface and
/// are never referenced by non-test code; the integration suite in `tests/onvif_e2e.rs` keeps
/// its own copy so it can script answers a unit test does not need.
#[cfg(test)]
mod fixtures {
    /// SOAP 1.2 `GetDeviceInformationResponse` answer.
    pub const DEVICE_INFORMATION: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetDeviceInformationResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Manufacturer>ExampleVendor</tds:Manufacturer><tds:Model>Model1</tds:Model></tds:GetDeviceInformationResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetCapabilitiesResponse` answer advertising device, media and PTZ services.
    pub const CAPABILITIES: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetCapabilitiesResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Capabilities><tds:Device><tds:XAddr>http://192.0.2.10/onvif/device_service</tds:XAddr></tds:Device><tds:Media><tds:XAddr>http://192.0.2.10/onvif/media_service</tds:XAddr></tds:Media><tds:PTZ><tds:XAddr>http://192.0.2.10/onvif/ptz_service</tds:XAddr></tds:PTZ></tds:Capabilities></tds:GetCapabilitiesResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetProfilesResponse` answer with a main `H264` profile and a `JPEG` sub-stream
    /// that hints at an audio output.
    pub const PROFILES: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetProfilesResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:Profiles token=\"profile_1\" fixed=\"true\"><tt:Name xmlns:tt=\"http://www.onvif.org/ver10/schema\">main</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles><trt:Profiles token=\"profile_2\"><tt:Name xmlns:tt=\"http://www.onvif.org/ver10/schema\">sub</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>JPEG</tt:Encoding><tt:Resolution><tt:Width>640</tt:Width><tt:Height>480</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration><tt:AudioOutputConfiguration><tt:Name>talkback</tt:Name></tt:AudioOutputConfiguration></trt:Profiles></trt:GetProfilesResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `GetStreamUriResponse` answer carrying an `rtsp://` URI on the device host.
    pub const STREAM_URI_RTSP: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetStreamUriResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:MediaUri><tt:Uri xmlns:tt=\"http://www.onvif.org/ver10/schema\">rtsp://192.0.2.10:554/live/profile_1</tt:Uri></trt:MediaUri></trt:GetStreamUriResponse></s:Body></s:Envelope>";

    /// SOAP 1.2 `Fault` answer.
    pub const FAULT: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text>ter:NotAuthorized</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>";
}

#[cfg(test)]
mod tests {
    use super::fixtures::{
        CAPABILITIES as CAPABILITIES_FIXTURE, DEVICE_INFORMATION as DEVICE_INFO_FIXTURE,
        FAULT as FAULT_FIXTURE, PROFILES as PROFILES_FIXTURE,
        STREAM_URI_RTSP as STREAM_URI_FIXTURE,
    };
    use super::*;

    fn device_url() -> Url {
        Url::parse("http://192.0.2.10/onvif/device_service").expect("url valid")
    }

    fn config() -> OnvifConfig {
        OnvifConfig::new(device_url()).expect("config valid")
    }

    #[test]
    fn xml_escape_escapes_the_five_predefined_characters() {
        assert_eq!(xml_escape("a&b<c>d\"e'f"), "a&amp;b&lt;c&gt;d&quot;e&apos;f");
        assert_eq!(xml_escape("plain"), "plain");
        assert_eq!(xml_escape(""), "");
    }

    #[test]
    fn envelope_uses_soap_1_2_and_keeps_the_body() {
        let envelope = build_soap_envelope("<tds:GetProfiles/>");
        assert!(envelope.contains("http://www.w3.org/2003/05/soap-envelope"));
        assert!(envelope.contains("<s:Body><tds:GetProfiles/></s:Body>"));
        assert!(envelope.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    }

    #[test]
    fn extract_element_text_is_namespace_prefix_agnostic() {
        assert_eq!(
            extract_element_text(DEVICE_INFO_FIXTURE, "Manufacturer").as_deref(),
            Some("ExampleVendor")
        );
        let unprefixed = "<GetDeviceInformationResponse><Manufacturer>ExampleVendor</Manufacturer></GetDeviceInformationResponse>";
        assert_eq!(
            extract_element_text(unprefixed, "Manufacturer").as_deref(),
            Some("ExampleVendor")
        );
        assert_eq!(extract_element_text(DEVICE_INFO_FIXTURE, "Missing"), None);
        assert_eq!(
            extract_element_text("<a>   padded   </a>", "a").as_deref(),
            Some("padded")
        );
    }

    #[test]
    fn extract_element_text_decodes_entities_and_strips_control_characters() {
        let xml = "<a>Example &amp; Co&#65;</a>";
        assert_eq!(extract_element_text(xml, "a").as_deref(), Some("Example & CoA"));
        let noisy = "<a>Exam\u{0007}ple</a>";
        assert_eq!(extract_element_text(noisy, "a").as_deref(), Some("Example"));
    }

    #[test]
    fn extract_element_text_caps_at_the_documented_length() {
        let long = "a".repeat(MAX_PARSED_TEXT_LEN + 64);
        let xml = format!("<a>{long}</a>");
        let value = extract_element_text(&xml, "a").expect("text present");
        assert_eq!(value.chars().count(), MAX_PARSED_TEXT_LEN);
    }

    #[test]
    fn extract_element_text_ignores_self_closing_and_nested_matches() {
        assert_eq!(extract_element_text("<a/>", "a"), None);
        let nested = "<a><a>inner</a>outer</a>";
        assert_eq!(extract_element_text(nested, "a").as_deref(), Some("innerouter"));
        let unterminated = "<a>text";
        assert_eq!(extract_element_text(unterminated, "a"), None);
    }

    #[test]
    fn extract_all_element_text_caps_the_number_of_entries() {
        let mut xml = String::from("<root>");
        for index in 0..(MAX_ELEMENT_MATCHES + 8) {
            xml.push_str(&format!("<n>{index}</n>"));
        }
        xml.push_str("</root>");
        let values = extract_all_element_text(&xml, "n");
        assert_eq!(values.len(), MAX_ELEMENT_MATCHES);
        assert_eq!(values.first().map(String::as_str), Some("0"));
    }

    #[test]
    fn extract_element_attribute_reads_the_profile_token() {
        assert_eq!(
            extract_element_attribute(PROFILES_FIXTURE, "Profiles", "token").as_deref(),
            Some("profile_1")
        );
        assert_eq!(
            extract_element_attribute(PROFILES_FIXTURE, "Profiles", "fixed").as_deref(),
            Some("true")
        );
        assert_eq!(
            extract_element_attribute(PROFILES_FIXTURE, "Profiles", "absent"),
            None
        );
    }

    #[test]
    fn parse_resolution_accepts_both_spellings() {
        let expected = Resolution {
            width: 1920,
            height: 1080,
        };
        assert_eq!(parse_resolution("1920x1080"), Some(expected.clone()));
        assert_eq!(parse_resolution(" 1920X1080 "), Some(expected.clone()));
        let xml = "<tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution>";
        assert_eq!(parse_resolution(xml), Some(expected));
        assert_eq!(parse_resolution("garbage"), None);
        assert_eq!(parse_resolution("99999999999999x1"), None);
        assert_eq!(parse_resolution("<a><b>1</b></a>"), None);
    }

    #[test]
    fn parse_resolution_reads_the_first_profile() {
        let (inner, token) = select_profile(PROFILES_FIXTURE, None).expect("profile selected");
        assert_eq!(token, "profile_1");
        let resolution = parse_resolution(inner).expect("resolution present");
        assert_eq!(resolution.width, 1920);
        assert_eq!(resolution.height, 1080);
        assert_eq!(
            extract_element_text(inner, "Encoding").as_deref(),
            Some("H264")
        );
    }

    #[test]
    fn select_profile_honours_a_configured_token() {
        let (inner, token) =
            select_profile(PROFILES_FIXTURE, Some("profile_2")).expect("profile selected");
        assert_eq!(token, "profile_2");
        assert_eq!(
            extract_element_text(inner, "Encoding").as_deref(),
            Some("JPEG")
        );
        assert!(select_profile(PROFILES_FIXTURE, Some("profile_9")).is_err());
        assert!(select_profile("<a/>", None).is_err());
    }

    #[test]
    fn capability_addresses_are_scoped_to_their_service() {
        assert_eq!(
            capability_xaddr(CAPABILITIES_FIXTURE, "Media").as_deref(),
            Some("http://192.0.2.10/onvif/media_service")
        );
        assert_eq!(
            capability_xaddr(CAPABILITIES_FIXTURE, "PTZ").as_deref(),
            Some("http://192.0.2.10/onvif/ptz_service")
        );
        assert_eq!(capability_xaddr(CAPABILITIES_FIXTURE, "Imaging"), None);
    }

    #[test]
    fn service_urls_must_stay_on_the_device_host_and_scheme() {
        let device = device_url();
        let good = parse_service_url("http://192.0.2.10/onvif/media", &device, "the Media service address")
            .expect("same host accepted");
        assert_eq!(good.host_str(), Some("192.0.2.10"));
        assert!(parse_service_url("http://198.51.100.7/onvif", &device, "the Media service address").is_err());
        assert!(parse_service_url("rtsp://192.0.2.10/live", &device, "the Media service address").is_err());
        assert!(parse_service_url("http://user:pw@192.0.2.10/onvif", &device, "the Media service address").is_err());
        assert!(parse_service_url("not a url", &device, "the Media service address").is_err());
        // The port is deliberately not pinned: a device may advertise a different media port
        // on the same host.
        assert!(parse_service_url(
            "http://192.0.2.10:8080/onvif/media",
            &device,
            "the Media service address"
        )
        .is_ok());
        // The scheme must match exactly: an https device must never be downgraded to http.
        let secure = Url::parse("https://192.0.2.10/onvif/device_service").expect("url valid");
        assert!(parse_service_url("http://192.0.2.10/onvif/media", &secure, "the Media service address").is_err());
        assert!(parse_service_url("https://192.0.2.10/onvif/media", &secure, "the Media service address").is_ok());
        // The host comparison is case-insensitive.
        assert!(parse_service_url(
            "http://192.0.2.10/onvif/media",
            &device,
            "the Media service address"
        )
        .is_ok());
    }

    #[test]
    fn a_device_supplied_stream_uri_is_pinned_to_the_device_host() {
        let device = device_url();
        // Same host, no credentials, scheme no weaker than the device URL's: accepted.
        assert!(pin_stream_uri(
            &Url::parse("http://192.0.2.10:8080/mjpeg/stream?channel=1").expect("url valid"),
            &device
        )
        .is_ok());
        // Another host (RFC 5737 documentation range) is refused.
        let off_host = Url::parse("http://198.51.100.7/mjpeg/stream").expect("url valid");
        assert!(pin_stream_uri(&off_host, &device).is_err());
        // Embedded credentials are refused.
        let credentialed =
            Url::parse("http://user:pw@192.0.2.10/mjpeg").expect("url valid");
        assert!(pin_stream_uri(&credentialed, &device).is_err());
        // A non-http(s) scheme is refused.
        let rtsp = Url::parse("rtsp://192.0.2.10:554/live").expect("url valid");
        assert!(pin_stream_uri(&rtsp, &device).is_err());
        // An https device must never be handed back an http stream URI.
        let secure = Url::parse("https://192.0.2.10/onvif/device_service").expect("url valid");
        let downgraded = Url::parse("http://192.0.2.10/mjpeg").expect("url valid");
        assert!(pin_stream_uri(&downgraded, &secure).is_err());
        let upgraded = Url::parse("https://192.0.2.10/mjpeg").expect("url valid");
        assert!(pin_stream_uri(&upgraded, &secure).is_ok());
        // An http device may hand back an https stream URI (no weaker).
        let stronger = Url::parse("https://192.0.2.10/mjpeg").expect("url valid");
        assert!(pin_stream_uri(&stronger, &device).is_ok());
    }

    #[test]
    fn conformant_upper_case_encodings_are_accepted_and_normalised() {
        assert_eq!(normalize_codec("H264").as_deref(), Some("h264"));
        assert_eq!(normalize_codec("JPEG").as_deref(), Some("jpeg"));
        assert_eq!(normalize_codec("h264").as_deref(), Some("h264"));
        // Anything outside the allowlist stays rejected, in either case.
        for bad in ["", "H264 ", "h264/h265", "H.264/AVC", "not a codec"] {
            assert_eq!(normalize_codec(bad), None, "codec '{bad}' must be rejected");
        }
        assert_eq!(
            normalize_codec(&"A".repeat(crate::schemas::MAX_CODEC_LEN + 1)),
            None,
            "an over-long codec must be rejected"
        );
    }

    #[test]
    fn soap_faults_are_rejected_without_quoting_the_body() {
        let err = reject_soap_fault(FAULT_FIXTURE, "GetStreamUri").expect_err("fault rejected");
        let rendered = err.to_string();
        assert!(rendered.contains("SOAP Fault"));
        assert!(!rendered.contains("NotAuthorized"));
        assert!(reject_soap_fault(DEVICE_INFO_FIXTURE, "GetDeviceInformation").is_ok());
    }

    #[test]
    fn stream_uri_is_read_from_the_media_uri() {
        assert_eq!(
            extract_element_text(STREAM_URI_FIXTURE, "Uri").as_deref(),
            Some("rtsp://192.0.2.10:554/live/profile_1")
        );
    }

    #[test]
    fn optional_labels_are_validated() {
        assert_eq!(
            optional_label(DEVICE_INFO_FIXTURE, "Manufacturer").expect("label accepted"),
            Some("ExampleVendor".to_string())
        );
        assert_eq!(
            optional_label(DEVICE_INFO_FIXTURE, "SerialNumber").expect("absent label"),
            None
        );
        let long = "a".repeat(MAX_PARSED_TEXT_LEN + 32);
        let hostile = format!("<a><Manufacturer>{long}</Manufacturer></a>");
        assert!(optional_label(&hostile, "Manufacturer").is_err());
    }

    #[test]
    fn config_debug_redacts_credentials_and_url_details() {
        let config = config()
            // The device URL is plain http here, so cleartext credentials must be opted into
            // explicitly before they can be configured at all.
            .with_allow_cleartext_credentials(true)
            .with_credentials("camera_user", "not-a-real-password")
            .expect("credentials accepted")
            .with_profile_token("profile_1")
            .expect("token accepted")
            .with_stream_bridge(
                Url::parse("http://127.0.0.1:8090/bridge").expect("url valid"),
            )
            .expect("bridge accepted")
            .with_rtsp_probe(true);
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("camera_user"));
        assert!(!rendered.contains("not-a-real-password"));
        // The field name legitimately contains "device_service"; what must never appear is the
        // URL path, query or fragment.
        assert!(!rendered.contains("/onvif/device_service"));
        assert!(!rendered.contains("/bridge"));
        assert!(rendered.contains("[redacted]"));
        assert!(rendered.contains("http://192.0.2.10"));
    }

    #[test]
    fn backend_debug_redacts_credentials_too() {
        let config = config()
            .with_allow_cleartext_credentials(true)
            .with_credentials("camera_user", "not-a-real-password")
            .expect("credentials accepted");
        let backend = OnvifBackend::new(config, EgressPolicy::deny_all()).expect("backend valid");
        let rendered = format!("{backend:?}");
        assert!(!rendered.contains("not-a-real-password"));
        assert!(rendered.contains("[redacted]"));
    }

    #[test]
    fn config_rejects_rtsp_device_service_url_and_embedded_credentials() {
        let rtsp = Url::parse("rtsp://192.0.2.10/onvif").expect("url valid");
        assert!(OnvifConfig::new(rtsp).is_err());

        let with_credentials =
            Url::parse("http://camera_user:pw@192.0.2.10/onvif/device_service").expect("url valid");
        assert!(OnvifConfig::new(with_credentials).is_err());

        let mut other_host = config();
        other_host.device_service_url =
            Url::parse("http://192.0.2.11/onvif/device_service").expect("url valid");
        assert!(other_host.validate().is_ok());
    }

    #[test]
    fn config_rejects_bad_credentials_tokens_and_caps() {
        let base = config();
        assert!(base
            .clone()
            .with_credentials("camera_user", "pw\r\nInjected: 1")
            .is_err());
        assert!(base.clone().with_credentials("camera:user", "pw").is_err());
        assert!(base.clone().with_credentials("", "pw").is_err());
        assert!(base.clone().with_profile_token("bad token").is_err());
        assert!(base.clone().with_profile_token("").is_err());
        assert!(base
            .clone()
            .with_stream_bridge(Url::parse("rtsp://127.0.0.1:554/live").expect("url valid"))
            .is_err());

        let mut too_big = base.clone();
        too_big.max_response_bytes = MAX_SOAP_RESPONSE_BYTES + 1;
        assert!(too_big.validate().is_err());

        let mut zero_timeout = base;
        zero_timeout.request_timeout = Duration::from_secs(0);
        assert!(zero_timeout.validate().is_err());
    }

    #[test]
    fn config_accepts_the_documented_defaults() {
        let config = config();
        assert_eq!(config.request_timeout, DEFAULT_REQUEST_TIMEOUT);
        assert_eq!(config.max_response_bytes, MAX_SOAP_RESPONSE_BYTES);
        assert!(!config.rtsp_probe);
        assert!(config.username.is_none());
        assert!(config.stream_bridge_url.is_none());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn basic_auth_header_is_built_from_the_config() {
        let backend = OnvifBackend::new(
            config()
                .with_allow_cleartext_credentials(true)
                .with_credentials("camera_user", "pw")
                .expect("credentials accepted"),
            EgressPolicy::deny_all(),
        )
        .expect("backend valid");
        let header = backend
            .basic_auth_header()
            .expect("header built")
            .expect("credentials present");
        assert_eq!(header, "Basic Y2FtZXJhX3VzZXI6cHc=");

        let anonymous = OnvifBackend::new(config(), EgressPolicy::deny_all()).expect("valid");
        assert!(anonymous
            .basic_auth_header()
            .expect("header built")
            .is_none());
    }

    #[test]
    fn cleartext_credentials_are_refused_unless_explicitly_allowed() {
        // Configuration time: the setter refuses a plain http device URL by default.
        let refused = config()
            .with_credentials("camera_user", "pw")
            .expect_err("cleartext credentials must be refused by default");
        assert!(matches!(refused, CameraError::InvalidConfig(_)));
        assert!(!refused.to_string().contains("camera_user"));
        assert!(!refused.to_string().contains("pw"));

        // An https device URL needs no opt-in.
        let secure = OnvifConfig::new(
            Url::parse("https://192.0.2.10/onvif/device_service").expect("url valid"),
        )
        .expect("config valid")
        .with_credentials("camera_user", "pw")
        .expect("https credentials are accepted");
        let backend = OnvifBackend::new(secure, EgressPolicy::deny_all()).expect("backend valid");
        assert!(backend
            .basic_auth_header()
            .expect("header built")
            .is_some());

        // Construction time: the fields are public, so a directly assigned credential over http
        // is refused again when the backend is built.
        let mut smuggled = config();
        smuggled.username = Some("camera_user".to_string());
        smuggled.password = Some("pw".to_string());
        let err = OnvifBackend::new(smuggled, EgressPolicy::deny_all())
            .expect_err("a smuggled cleartext credential must still be refused");
        assert!(matches!(err, CameraError::InvalidConfig(_)));
        assert!(!err.to_string().contains("camera_user"));
    }

    #[test]
    fn base64_matches_the_rfc_4648_vectors() {
        assert_eq!(base64_standard(b""), "");
        assert_eq!(base64_standard(b"f"), "Zg==");
        assert_eq!(base64_standard(b"fo"), "Zm8=");
        assert_eq!(base64_standard(b"foo"), "Zm9v");
        assert_eq!(base64_standard(b"foob"), "Zm9vYg==");
        assert_eq!(base64_standard(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_standard(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn ptz_bodies_carry_a_bounded_velocity_vector() {
        let body = continuous_move_body("profile_1", -0.5, 0.0, 0.0, Some("PT2S"));
        assert!(body.contains("<tptz:ProfileToken>profile_1</tptz:ProfileToken>"));
        assert!(body.contains("x=\"-0.500\" y=\"0\""));
        assert!(body.contains("<tptz:Timeout>PT2S</tptz:Timeout>"));
        assert!(stop_body("profile_1").contains("<tptz:PanTilt>true</tptz:PanTilt>"));
        let preset = goto_preset_body("profile_1", "preset_2");
        assert!(preset.contains("<tptz:PresetToken>preset_2</tptz:PresetToken>"));
        assert_eq!(format_velocity(f64::NAN), "0");
        assert_eq!(format_velocity(-0.0), "0");
    }

    #[test]
    fn ptz_timeout_is_capped_and_rounded_up() {
        assert_eq!(ptz_timeout(None), None);
        assert_eq!(ptz_timeout(Some(0)), None);
        assert_eq!(ptz_timeout(Some(1)).as_deref(), Some("PT1S"));
        assert_eq!(ptz_timeout(Some(1_500)).as_deref(), Some("PT2S"));
        assert_eq!(
            ptz_timeout(Some(MAX_PTZ_TIMEOUT_MS + 60_000)).as_deref(),
            Some("PT60S")
        );
    }

    #[test]
    fn request_bodies_escape_tokens() {
        let body = stream_uri_body("profile_1");
        assert!(body.contains("<trt:ProfileToken>profile_1</trt:ProfileToken>"));
        assert!(body.contains("RTP-Unicast"));
        assert!(body.contains("<tt:Protocol>RTSP</tt:Protocol>"));
        assert!(device_information_body().contains("GetDeviceInformation"));
        assert!(capabilities_body().contains("<tds:Category>All</tds:Category>"));
        assert!(profiles_body().contains("GetProfiles"));
    }

    #[test]
    fn http_response_parsing_reads_status_and_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 5\r\n\r\nhello";
        let response = parse_http_response(raw, MAX_HTTP_HEADER_BYTES, 64).expect("parsed");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello".to_vec());
    }

    #[test]
    fn http_response_parsing_decodes_chunked_bodies() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let response = parse_http_response(raw, MAX_HTTP_HEADER_BYTES, 64).expect("parsed");
        assert_eq!(response.body, b"hello world".to_vec());
    }

    #[test]
    fn http_response_parsing_rejects_bad_and_oversized_answers() {
        let not_http = b"NOTHTTP\r\n\r\nbody";
        assert!(parse_http_response(not_http, MAX_HTTP_HEADER_BYTES, 64).is_err());

        let no_headers = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n";
        assert!(parse_http_response(no_headers, MAX_HTTP_HEADER_BYTES, 64).is_err());

        let too_long = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nhello";
        assert!(parse_http_response(too_long, MAX_HTTP_HEADER_BYTES, 64).is_err());

        let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhello";
        assert!(parse_http_response(truncated, MAX_HTTP_HEADER_BYTES, 64).is_err());

        let bad_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n";
        assert!(parse_http_response(bad_chunk, MAX_HTTP_HEADER_BYTES, 64).is_err());
    }

    #[test]
    fn request_target_and_host_header_are_built_safely() {
        let url = device_url();
        assert_eq!(request_target(&url).expect("target"), "/onvif/device_service");
        assert_eq!(host_header(&url).expect("host"), "192.0.2.10");
        let with_port = Url::parse("http://192.0.2.10:8080/onvif?a=1").expect("url valid");
        assert_eq!(request_target(&with_port).expect("target"), "/onvif?a=1");
        assert_eq!(host_header(&with_port).expect("host"), "192.0.2.10:8080");
        let ipv6 = Url::parse("http://[2001:db8::1]:8080/onvif").expect("url valid");
        assert_eq!(host_header(&ipv6).expect("host"), "[2001:db8::1]:8080");
        // `Url::host_str` already brackets an IPv6 literal, so the address string must not be
        // double-bracketed.
        let ipv6_host = Url::parse("http://[2001:db8::1]/")
            .expect("url valid")
            .host_str()
            .expect("host present")
            .to_string();
        assert_eq!(socket_addr_string(&ipv6_host, 554), "[2001:db8::1]:554");
        assert_eq!(bare_host(&ipv6_host), "2001:db8::1");
        let v4_host = Url::parse("http://192.0.2.10/")
            .expect("url valid")
            .host_str()
            .expect("host present")
            .to_string();
        assert_eq!(socket_addr_string(&v4_host, 554), "192.0.2.10:554");
    }

    #[test]
    fn token_and_credential_validators_are_strict() {
        assert!(is_valid_token("profile_1"));
        assert!(is_valid_token("Profile-1.main"));
        assert!(!is_valid_token(""));
        assert!(!is_valid_token("bad token"));
        assert!(!is_valid_token(&"a".repeat(MAX_TOKEN_LEN + 1)));
        assert!(is_valid_credential("pw"));
        assert!(!is_valid_credential("pw\n"));
        assert!(!is_valid_credential(""));
        assert!(!is_valid_username("camera:user"));
        assert!(is_valid_username("camera_user"));
    }

    #[test]
    fn a_stream_bridge_must_be_local_and_credential_free_in_its_url() {
        // A bridge URL may not carry a query string or a fragment: it becomes a media-proxy
        // upstream, and a query string is where a credential would hide.
        for bad in [
            "http://127.0.0.1:8090/bridge?token=private",
            "http://127.0.0.1:8090/bridge#frag",
        ] {
            let url = Url::parse(bad).expect("url valid");
            assert!(
                validate_bridge_url(&url).is_err(),
                "bridge '{bad}' must be refused"
            );
        }
        validate_bridge_url(&Url::parse("http://127.0.0.1:8090/bridge").expect("url valid"))
            .expect("a plain loopback bridge is accepted");

        // The host is pinned against the egress policy when the backend is built.
        let loopback = OnvifBackend::new(
            config()
                .with_stream_bridge(Url::parse("http://127.0.0.1:8090/bridge").expect("url valid"))
                .expect("bridge accepted"),
            EgressPolicy::local_only(["127.0.0.1/32"]),
        )
        .expect("a loopback bridge builds");
        assert!(loopback.validate_bridge().is_ok());

        // A bridge outside the declared CIDRs is refused, and the message names neither the
        // host nor any CIDR.
        let outside = OnvifBackend::new(
            config()
                .with_stream_bridge(
                    Url::parse("http://198.51.100.7:8090/bridge").expect("url valid"),
                )
                .expect("bridge shape is valid"),
            EgressPolicy::local_only(["127.0.0.1/32"]),
        )
        .expect_err("a bridge outside the declared egress must be refused");
        let rendered = outside.to_string();
        assert!(!rendered.contains("198.51.100.7"));
        assert!(!rendered.contains("127.0.0.1"));

        // Inside the declared CIDRs, but plain http on a non-loopback host: still refused.
        let lan = config()
            .with_stream_bridge(Url::parse("http://198.51.100.9:8090/bridge").expect("url valid"))
            .expect("bridge shape is valid");
        assert!(OnvifBackend::new(lan, EgressPolicy::local_only(["198.51.100.0/24"])).is_err());
    }

    #[test]
    fn a_bridge_credential_becomes_an_upstream_header_not_a_url() {
        let bridge =
            Url::parse("http://bridge_user:bridge_pw@127.0.0.1:8090/bridge").expect("url valid");
        let (clean, header) = split_bridge_credentials(&bridge).expect("credential is split");
        assert!(clean.username().is_empty(), "the upstream URL must carry no user");
        assert!(clean.password().is_none());
        assert_eq!(clean.as_str(), "http://127.0.0.1:8090/bridge");
        assert_eq!(header.as_deref(), Some("Basic YnJpZGdlX3VzZXI6YnJpZGdlX3B3"));

        let anonymous = Url::parse("http://127.0.0.1:8090/bridge").expect("url valid");
        let (clean, header) = split_bridge_credentials(&anonymous).expect("no credential");
        assert_eq!(clean, anonymous);
        assert!(header.is_none());
    }

    #[test]
    fn host_checks_only_accept_loopback_and_declared_cidrs() {
        assert!(host_is_loopback("127.0.0.1"));
        assert!(host_is_loopback("localhost"));
        assert!(host_is_loopback("[::1]"));
        assert!(!host_is_loopback("198.51.100.9"));
        assert!(host_in_cidrs("198.51.100.9", &["198.51.100.0/24".to_string()]));
        assert!(!host_in_cidrs("198.51.101.9", &["198.51.100.0/24".to_string()]));
        // A name is never accepted: this backend does not resolve it.
        assert!(!host_in_cidrs("bridge.example", &["198.51.100.0/24".to_string()]));
        assert!(ip_in_cidr("198.51.100.9".parse().expect("ip"), "198.51.100.0/24"));
        assert!(!ip_in_cidr("198.51.100.9".parse().expect("ip"), "198.51.100.0/33"));
        assert!(!ip_in_cidr("198.51.100.9".parse().expect("ip"), "not a cidr"));
        assert!(!ip_in_cidr("::1".parse().expect("ip"), "198.51.100.0/24"));
    }

    #[test]
    fn a_complete_response_is_detected_without_waiting_for_end_of_stream() {
        let with_length = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        assert!(response_is_complete(&with_length, MAX_HTTP_HEADER_BYTES, 64));
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel".to_vec();
        assert!(!response_is_complete(&short, MAX_HTTP_HEADER_BYTES, 64));

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec();
        assert!(response_is_complete(&chunked, MAX_HTTP_HEADER_BYTES, 64));
        let unterminated =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n".to_vec();
        assert!(!response_is_complete(&unterminated, MAX_HTTP_HEADER_BYTES, 64));

        // No framing at all: there is no detectable end, so reading continues to end-of-stream.
        let unframed = b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec();
        assert!(!response_is_complete(&unframed, MAX_HTTP_HEADER_BYTES, 64));
        // No complete header block yet.
        assert!(!response_is_complete(b"HTTP/1.1 200 OK\r\n", MAX_HTTP_HEADER_BYTES, 64));
    }

    #[test]
    fn the_backend_declares_its_egress_and_whether_it_holds_a_secret() {
        let anonymous = OnvifBackend::new(config(), EgressPolicy::local_only(["127.0.0.1/32"]))
            .expect("backend valid");
        assert_eq!(
            anonymous.egress_rule(),
            Some(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()]
            })
        );
        assert!(!anonymous.holds_direct_secret());

        let credentialed = OnvifBackend::new(
            config()
                .with_allow_cleartext_credentials(true)
                .with_credentials("camera_user", "pw")
                .expect("credentials accepted"),
            EgressPolicy::deny_all(),
        )
        .expect("backend valid");
        assert!(credentialed.holds_direct_secret());
        assert_eq!(credentialed.egress_rule(), Some(EgressRule::None));
    }
}
