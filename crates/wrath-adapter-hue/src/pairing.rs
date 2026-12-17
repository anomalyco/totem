//! Clean-room Philips Hue Link-Button Pairing flow.
//!
//! A Hue bridge only issues a new `hue-application-key` while its physical link button
//! is pressed, and the official local pairing endpoint (`POST /api`) answers with a
//! `type: 101` error until then. This module owns that exchange end to end:
//!
//! 1. validate the [`HuePairingConfig`] (bare HTTPS origin by default, strictly local CIDRs),
//! 2. build a hardened local-only HTTPS/HTTP client that enforces [`EgressPolicy::local_only`]
//!    (pairing must never become an SSRF window) and verifies the bridge's TLS certificate via
//!    either a pre-configured CA PEM, a pre-configured `sha256/<base64>` SPKI pin, or Hue
//!    bridge trust-on-first-use verification (checking the 16-hex lowercase bridge ID CN and
//!    Signify/self-signed bridge CA rules while capturing the leaf `sha256/<base64>` SPKI pin),
//! 3. poll `POST {base_url}/api` with the requested `devicetype` until the bridge returns
//!    a `success.username`, the deadline expires, the attempt budget runs out, or the
//!    caller's shutdown signal fires,
//! 4. hand back [`HueCredentials`] whose `Debug` output redacts both keys and carries any
//!    captured `tls_spki_pin` for pinned runtime connections.
//!
//! Every wait is bounded by the remaining pairing deadline, and the sleep between polls
//! races the shutdown signal, so cancellation is immediate rather than poll-interval-late.

use std::error::Error as StdError;
use std::fmt;
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use parking_lot::Mutex;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use ring::digest;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{
    CertificateError, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::Instant;
use wrath_adapter_sdk::tls_pin::PinnedBridgeCertVerifier;
use wrath_adapter_sdk::wrath_core::is_strictly_local_cidr;
use wrath_adapter_sdk::{EgressPolicy, SdkError, SdkResult};
use url::Url;

use crate::{HueAdapterConfig, DEFAULT_LOCAL_CIDRS};

/// `devicetype` sent when pairing: `<app name>#<instance name>`.
///
/// The `wrath#adapter` form keeps the generated key clearly attributable to this Adapter
/// in the bridge's own application list.
pub const DEFAULT_PAIRING_DEVICETYPE: &str = "wrath#adapter";

/// Hue pairing error type meaning "the link button was not pressed".
pub const HUE_ERR_LINK_BUTTON_NOT_PRESSED: u32 = 101;

/// Default delay between link-button polls.
pub const DEFAULT_PAIRING_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Default total time allowed for the user to press the link button.
pub const DEFAULT_PAIRING_TIMEOUT: Duration = Duration::from_secs(30);

/// Smallest accepted delay between link-button polls.
///
/// A faster loop would hammer the bridge with `POST /api` attempts while still being bounded
/// only by the pairing deadline, so configurations below this are rejected outright.
pub const MIN_PAIRING_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Maximum number of characters kept from a bridge-supplied error `description`.
const MAX_BRIDGE_ERROR_DESCRIPTION_LEN: usize = 256;

/// Maximum response body accepted from `POST /api` during pairing.
const MAX_PAIRING_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum accepted length of a Hue `devicetype` value.
const MAX_DEVICETYPE_LEN: usize = 40;
/// Maximum accepted length of the application-name half of a `devicetype`.
const MAX_APP_NAME_LEN: usize = 20;
/// Maximum accepted length of the instance-name half of a `devicetype`.
const MAX_INSTANCE_NAME_LEN: usize = 19;

/// Minimum connect timeout used while polling a link button.
const MIN_PAIRING_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);

/// Prefix required on RFC 7469 SHA-256 SPKI pins (`sha256/<base64>`).
const SPKI_PIN_PREFIX: &str = "sha256/";

/// Message returned when the deadline passes without a successful pairing.
const LINK_BUTTON_TIMEOUT_MSG: &str =
    "Hue bridge link button was not pressed before pairing timeout";
/// Message returned when the caller's shutdown signal cancels pairing.
const PAIRING_CANCELLED_MSG: &str = "Hue pairing cancelled by shutdown";

/// OID `2.5.4.3` (`commonName`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.4.10` (`organizationName`).
const OID_ORGANIZATION_NAME: &[u8] = &[0x55, 0x04, 0x0a];

/// Fresh copy of [`DEFAULT_LOCAL_CIDRS`] as owned strings.
fn default_local_cidrs() -> Vec<String> {
    DEFAULT_LOCAL_CIDRS
        .iter()
        .map(|cidr| (*cidr).to_string())
        .collect()
}

/// Returns `true` when `id` is a valid 16-hex-character Hue bridge ID.
pub fn is_valid_hue_bridge_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` when `id` is a canonical 16-lowercase-hex Hue bridge ID as carried in a
/// real Philips Hue bridge leaf certificate Common Name (`CN`).
pub fn is_canonical_hue_bridge_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates and normalizes a Hue bridge ID to 16 lowercase hexadecimal characters.
pub fn normalize_hue_bridge_id(id: &str) -> SdkResult<String> {
    let trimmed = id.trim();
    if !is_valid_hue_bridge_id(trimmed) {
        return Err(SdkError::Protocol(format!(
            "hue bridge_id '{trimmed}' must be exactly 16 hexadecimal characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Returns `true` when `pin` has the shape `sha256/<base64>` decoding to a 32-byte SHA-256 digest.
pub fn is_valid_spki_pin(pin: &str) -> bool {
    let Some(b64) = pin.trim().strip_prefix(SPKI_PIN_PREFIX) else {
        return false;
    };
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .is_ok_and(|bytes| bytes.len() == 32)
}

/// Validates a `sha256/<base64>` SPKI pin and returns its trimmed canonical text.
pub fn validate_spki_pin(pin: &str) -> SdkResult<String> {
    let trimmed = pin.trim();
    if !is_valid_spki_pin(trimmed) {
        return Err(SdkError::Tls(
            "tls_spki_pin must have the form 'sha256/<base64>' encoding a 32-byte SHA-256 digest"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Computes the RFC 7469 `sha256/<base64>` SPKI pin for a DER-encoded X.509 certificate.
pub fn spki_pin_from_cert_der(cert_der: &[u8]) -> SdkResult<String> {
    let info = parse_x509_cert_info(cert_der).ok_or_else(|| {
        SdkError::Tls("failed to parse X.509 certificate SubjectPublicKeyInfo".to_string())
    })?;
    Ok(spki_pin_from_spki_der(&info.spki_der))
}

pub(crate) fn spki_pin_from_spki_der(spki_der: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, spki_der);
    let encoded = base64::engine::general_purpose::STANDARD.encode(hash.as_ref());
    format!("{SPKI_PIN_PREFIX}{encoded}")
}

pub(crate) fn constant_time_str_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn spki_pin_matches_cert(cert_der: &[u8], expected_pin: &str) -> bool {
    parse_x509_cert_info(cert_der)
        .is_some_and(|info| constant_time_str_eq(&spki_pin_from_spki_der(&info.spki_der), expected_pin))
}

fn cert_der_to_pem(cert_der: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(cert_der);
    let mut out = String::with_capacity(b64.len() + 80);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out.into_bytes()
}

/// Configuration for the Hue link-button pairing flow.
///
/// Build it with [`HuePairingConfig::new`], refine it with the `with_*` methods, then pass it
/// to [`pair_hue_bridge`]. [`HuePairingConfig::validate`] runs inside pairing, but is public so
/// a caller can surface configuration mistakes before touching the network.
#[derive(Clone)]
pub struct HuePairingConfig {
    /// Bridge base URL, e.g. `https://192.168.1.20` (or `http://` for a plain local mock).
    ///
    /// Must be a bare origin (`scheme://host[:port]`); see [`HuePairingConfig::validate`].
    pub base_url: String,
    /// `devicetype` requested from the bridge, `"wrath#adapter"` by default.
    pub devicetype: String,
    /// Whether the bridge should also return a `clientkey` (entertainment streaming key).
    pub generate_client_key: bool,
    /// Local CIDRs pairing may reach; defaults to [`DEFAULT_LOCAL_CIDRS`].
    pub allowed_cidrs: Vec<String>,
    /// Optional expected 16-hex Hue bridge ID (for example from mDNS discovery).
    ///
    /// When set, the bridge's TLS leaf certificate Subject Common Name (`CN`) must match this
    /// bridge ID (case-normalized to lowercase).
    pub bridge_id: Option<String>,
    /// Optional bridge CA certificate in PEM format, pinning TLS trust to it alone.
    pub pinned_ca_pem: Option<Vec<u8>>,
    /// Optional pre-configured `sha256/<base64>` leaf SPKI pin.
    ///
    /// When neither `pinned_ca_pem` nor `tls_spki_pin` is supplied, pairing verifies the bridge's
    /// certificate using Hue bridge trust-on-first-use rules and returns the captured SPKI pin on
    /// [`HueCredentials::tls_spki_pin`].
    pub tls_spki_pin: Option<String>,
    /// Delay between link-button polls; must be at least [`MIN_PAIRING_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Total time allowed for the link button to be pressed.
    pub timeout: Duration,
    /// Optional hard cap on `POST /api` attempts (`None` = only the deadline bounds it).
    pub max_attempts: Option<usize>,
    /// Whether cleartext `http://` is permitted for a non-loopback bridge host.
    ///
    /// `false` by default: a real bridge is reached over HTTPS, and loopback plain-HTTP mocks
    /// stay usable. Only set this for a known plain-HTTP bridge on a trusted LAN.
    pub allow_insecure_http: bool,
}

impl fmt::Debug for HuePairingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HuePairingConfig")
            .field("base_url", &sanitized_url(&self.base_url))
            .field("devicetype", &self.devicetype)
            .field("generate_client_key", &self.generate_client_key)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("bridge_id", &self.bridge_id)
            .field("pinned_ca_pem_set", &self.pinned_ca_pem.is_some())
            .field("tls_spki_pin_set", &self.tls_spki_pin.is_some())
            .field("poll_interval", &self.poll_interval)
            .field("timeout", &self.timeout)
            .field("max_attempts", &self.max_attempts)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

impl HuePairingConfig {
    /// Creates a pairing configuration for `base_url` with production-safe defaults.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            devicetype: DEFAULT_PAIRING_DEVICETYPE.to_string(),
            generate_client_key: true,
            allowed_cidrs: default_local_cidrs(),
            bridge_id: None,
            pinned_ca_pem: None,
            tls_spki_pin: None,
            poll_interval: DEFAULT_PAIRING_POLL_INTERVAL,
            timeout: DEFAULT_PAIRING_TIMEOUT,
            max_attempts: None,
            allow_insecure_http: false,
        }
    }

    /// Sets the `devicetype` reported to the bridge.
    pub fn with_devicetype(mut self, devicetype: impl Into<String>) -> Self {
        self.devicetype = devicetype.into();
        self
    }

    /// Requests (or suppresses) a `clientkey` alongside the application key.
    pub fn with_generate_client_key(mut self, generate: bool) -> Self {
        self.generate_client_key = generate;
        self
    }

    /// Replaces the local CIDRs pairing is allowed to reach.
    pub fn with_allowed_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the expected 16-hex Hue bridge ID matched against the leaf certificate CN.
    pub fn with_bridge_id(mut self, bridge_id: impl Into<String>) -> Self {
        self.bridge_id = Some(bridge_id.into());
        self
    }

    /// Pins TLS trust strictly to the supplied bridge CA certificate in PEM format.
    pub fn with_pinned_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.pinned_ca_pem = Some(pem.into());
        self
    }

    /// Pins TLS trust to a pre-configured `sha256/<base64>` leaf SPKI pin.
    pub fn with_tls_spki_pin(mut self, pin: impl Into<String>) -> Self {
        self.tls_spki_pin = Some(pin.into());
        self
    }

    /// Sets the delay between link-button polls.
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Sets the total pairing deadline.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Caps how many pairing requests may be sent (`None` restores the deadline-only bound).
    pub fn with_max_attempts(mut self, max_attempts: Option<usize>) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    /// Explicitly permits cleartext `http://` to a non-loopback bridge host.
    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Validates the configuration without touching the network.
    pub fn validate(&self) -> SdkResult<()> {
        let url = self.parse_base_url()?;
        if url.scheme() == "http" && (self.tls_spki_pin.is_some() || self.pinned_ca_pem.is_some()) {
            return Err(SdkError::Tls(
                "a pinned bridge certificate needs an https:// base_url".to_string(),
            ));
        }
        validate_local_cidrs(&self.allowed_cidrs)?;
        validate_devicetype(&self.devicetype)?;
        if let Some(ref bridge_id) = self.bridge_id {
            let _ = normalize_hue_bridge_id(bridge_id)?;
        }
        if let Some(ref pin) = self.tls_spki_pin {
            let _ = validate_spki_pin(pin)?;
        }
        if self.timeout.is_zero() {
            return Err(SdkError::Protocol(
                "hue pairing timeout must be greater than zero".to_string(),
            ));
        }
        if self.poll_interval < MIN_PAIRING_POLL_INTERVAL {
            let min_ms = MIN_PAIRING_POLL_INTERVAL.as_millis();
            return Err(SdkError::Protocol(format!(
                "hue pairing poll_interval must be at least {min_ms}ms"
            )));
        }
        if self.max_attempts == Some(0) {
            return Err(SdkError::Protocol(
                "hue pairing max_attempts must be at least 1".to_string(),
            ));
        }
        Ok(())
    }

    /// Parses and policy-checks the bridge base URL, returning it for request building.
    ///
    /// A Hue bridge is a local device reached at one origin, so the URL must be a bare
    /// `scheme://host[:port]`: embedded userinfo, a query string, a fragment or an extra path
    /// segment are rejected instead of silently steering `POST /api` at another resource
    /// (URL smuggling). Cleartext `http://` is only accepted when the caller opted in with
    /// [`HuePairingConfig::with_allow_insecure_http`] or the host is loopback.
    fn parse_base_url(&self) -> SdkResult<Url> {
        if self.base_url.trim().is_empty() {
            return Err(SdkError::InvalidUrl(
                "hue pairing base_url must not be empty".to_string(),
            ));
        }
        if self.base_url.chars().any(char::is_whitespace) {
            return Err(SdkError::InvalidUrl(
                "hue pairing base_url must not contain whitespace".to_string(),
            ));
        }
        let parsed = Url::parse(&self.base_url).map_err(|e| SdkError::InvalidUrl(e.to_string()))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(SdkError::InvalidUrl(format!(
                    "hue pairing base_url scheme '{other}' is not supported; use http or https"
                )));
            }
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SdkError::InvalidUrl(
                "hue pairing base_url must not embed userinfo credentials".to_string(),
            ));
        }
        if parsed.query().is_some() {
            return Err(SdkError::InvalidUrl(
                "hue pairing base_url must not contain a query string".to_string(),
            ));
        }
        if parsed.fragment().is_some() {
            return Err(SdkError::InvalidUrl(
                "hue pairing base_url must not contain a fragment".to_string(),
            ));
        }
        if !matches!(parsed.path(), "" | "/") {
            return Err(SdkError::InvalidUrl(
                "hue pairing base_url must not contain a path; pass only scheme://host[:port]"
                    .to_string(),
            ));
        }
        let host = parsed.host_str().ok_or_else(|| {
            SdkError::InvalidUrl("hue pairing base_url is missing a host".to_string())
        })?;
        if parsed.scheme() == "http" && !self.allow_insecure_http && !is_loopback_host(host) {
            return Err(SdkError::InvalidUrl(format!(
                "hue pairing base_url '{host}' must use https; cleartext http is only allowed \
                 for loopback hosts or after with_allow_insecure_http(true)"
            )));
        }
        Ok(parsed)
    }
}

/// Returns `true` when `host` names the local machine (`localhost`, `127.0.0.0/8`, `::1`).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim_matches(['[', ']']);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

/// Requires every configured CIDR to be strictly private/local.
///
/// Pairing egress is *always* [`EgressPolicy::local_only`], and
/// [`wrath_adapter_sdk::wrath_core::is_strictly_local_cidr`] is the same predicate
/// `wrath_adapter_sdk::wrath_core::validate_sandbox_capabilities` applies to a manifest. A wide or public entry
/// such as `0.0.0.0/0`, `::/0` or `8.8.8.0/24` is therefore refused here too, instead of quietly
/// turning the link-button flow into an SSRF window. Empty lists are refused as well: "allow
/// nothing" is never a usable pairing policy and is far more likely a configuration mistake.
fn validate_local_cidrs(cidrs: &[String]) -> SdkResult<()> {
    if cidrs.is_empty() {
        return Err(SdkError::EgressDenied(
            "hue pairing allowed_cidrs must not be empty".to_string(),
        ));
    }
    for cidr in cidrs {
        if !is_strictly_local_cidr(cidr) {
            return Err(SdkError::EgressDenied(format!(
                "hue pairing CIDR '{cidr}' is not a strictly private/local range"
            )));
        }
    }
    Ok(())
}

/// Enforces Hue's `devicetype` shape: `<app>#<instance>`, printable ASCII, length-capped.
fn validate_devicetype(devicetype: &str) -> SdkResult<()> {
    if devicetype.is_empty() {
        return Err(SdkError::Protocol(
            "hue pairing devicetype must not be empty".to_string(),
        ));
    }
    if devicetype.len() > MAX_DEVICETYPE_LEN {
        return Err(SdkError::Protocol(format!(
            "hue pairing devicetype must be at most {MAX_DEVICETYPE_LEN} characters"
        )));
    }
    if !devicetype.chars().all(|c| c.is_ascii_graphic()) {
        return Err(SdkError::Protocol(
            "hue pairing devicetype must contain only non-whitespace printable ASCII characters"
                .to_string(),
        ));
    }
    let Some((app_name, instance_name)) = devicetype.split_once('#') else {
        return Err(SdkError::Protocol(
            "hue pairing devicetype must contain '#' separating app and instance names".to_string(),
        ));
    };
    if app_name.is_empty() {
        return Err(SdkError::Protocol(
            "hue pairing devicetype app name must not be empty".to_string(),
        ));
    }
    if app_name.len() > MAX_APP_NAME_LEN {
        return Err(SdkError::Protocol(format!(
            "hue pairing devicetype app name must be at most {MAX_APP_NAME_LEN} characters"
        )));
    }
    if instance_name.is_empty() {
        return Err(SdkError::Protocol(
            "hue pairing devicetype instance name must not be empty".to_string(),
        ));
    }
    if instance_name.len() > MAX_INSTANCE_NAME_LEN {
        return Err(SdkError::Protocol(format!(
            "hue pairing devicetype instance name must be at most {MAX_INSTANCE_NAME_LEN} characters"
        )));
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
enum CredentialTrust {
    Unpinned,
    Spki { pin: String },
    Captured { pin: String, cert_pem: Vec<u8> },
}

/// Application key plus optional entertainment `clientkey` and captured TLS pin issued by a Hue bridge.
///
/// Both keys are credentials. The hand-written [`fmt::Debug`] implementation redacts them so
/// they can never leak through logs, `tracing` fields, or a panic message that prints the struct.
#[derive(Clone, PartialEq, Eq)]
pub struct HueCredentials {
    application_key: String,
    client_key: Option<String>,
    trust: CredentialTrust,
}

impl HueCredentials {
    /// Creates credentials from an application key and an optional `clientkey`.
    pub fn new(application_key: impl Into<String>, client_key: Option<String>) -> Self {
        Self {
            application_key: application_key.into(),
            client_key,
            trust: CredentialTrust::Unpinned,
        }
    }

    /// Replacing the pin discards a leaf captured for a different key. As with
    /// adapter configuration, an invalid explicit pin fails at adapter build time.
    pub fn with_tls_spki_pin(mut self, pin: impl Into<String>) -> Self {
        let pin = pin.into();
        let pin = pin.trim();
        if self.tls_spki_pin() != Some(pin) {
            self.trust = CredentialTrust::Spki { pin: pin.to_owned() };
        }
        self
    }

    /// Derives trust from a single captured leaf. Malformed leaves and leaves
    /// that disagree with an existing pin leave the original trust unchanged.
    pub fn with_captured_cert_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        let cert_pem = pem.into();
        let Ok(certs) = wrath_adapter_sdk::validate_ca_pem_bundle(&cert_pem) else {
            return self;
        };
        if certs.len() != 1 {
            return self;
        }
        let Some(Ok(der)) = rustls_pemfile::certs(&mut Cursor::new(&cert_pem)).next() else {
            return self;
        };
        let Ok(pin) = spki_pin_from_cert_der(&der) else {
            return self;
        };
        if self.tls_spki_pin().is_none_or(|expected| expected == pin) {
            self.trust = CredentialTrust::Captured { pin, cert_pem };
        }
        self
    }

    /// Returns the `hue-application-key` used for authenticated CLIP v2 requests.
    pub fn application_key(&self) -> &str {
        &self.application_key
    }

    /// Returns the entertainment `clientkey`, when the bridge issued one.
    pub fn client_key(&self) -> Option<&str> {
        self.client_key.as_deref()
    }

    /// Returns the captured `sha256/<base64>` SPKI pin of the bridge's leaf TLS certificate,
    /// when pairing ran over HTTPS.
    pub fn tls_spki_pin(&self) -> Option<&str> {
        match &self.trust {
            CredentialTrust::Unpinned => None,
            CredentialTrust::Spki { pin } | CredentialTrust::Captured { pin, .. } => Some(pin),
        }
    }

    /// Returns the PEM-encoded leaf certificate captured during HTTPS pairing, when present.
    pub fn captured_cert_pem(&self) -> Option<&[u8]> {
        match &self.trust {
            CredentialTrust::Captured { cert_pem, .. } => Some(cert_pem),
            CredentialTrust::Unpinned | CredentialTrust::Spki { .. } => None,
        }
    }

    /// Builds a [`HueAdapterConfig`] for the bridge these credentials were issued by.
    ///
    /// Takes `&self` because callers commonly keep the paired credentials around (for a later
    /// re-pair, or for entertainment-streaming work) while the Adapter runs.
    #[allow(clippy::wrong_self_convention)]
    pub fn into_adapter_config(&self, base_url: impl Into<String>) -> HueAdapterConfig {
        let mut config = HueAdapterConfig::new(base_url, self.application_key.clone());
        if let Some(pin) = self.tls_spki_pin() {
            config = config.with_tls_spki_pin(pin);
        }
        if let Some(pem) = self.captured_cert_pem() {
            config = config.with_pinned_ca_pem(pem);
        }
        config
    }
}

impl fmt::Debug for HueCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HueCredentials")
            .field("application_key", &"[REDACTED]")
            .field("client_key", &"[REDACTED]")
            .field("client_key_present", &self.client_key.is_some())
            .field("tls_spki_pin", &self.tls_spki_pin())
            .field("captured_cert_pem_set", &self.captured_cert_pem().is_some())
            .finish()
    }
}

/// Outbound `POST /api` pairing payload.
#[derive(Debug, Clone, Serialize)]
struct HuePairRequest<'a> {
    pub devicetype: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generateclientkey: Option<bool>,
}

/// One element of the `POST /api` pairing response array.
#[derive(Debug, Clone, Deserialize)]
struct HuePairResponseItem {
    #[serde(default)]
    success: Option<HuePairSuccess>,
    #[serde(default)]
    error: Option<HuePairError>,
}

/// Successful pairing payload (`{"success":{"username":"...","clientkey":"..."}}`).
///
/// Both fields are credentials. The hand-written [`fmt::Debug`] implementation redacts them, so
/// an accidental `{:?}` of a response item can never write a freshly issued key to a log.
#[derive(Clone, Deserialize)]
struct HuePairSuccess {
    #[serde(default)]
    username: String,
    #[serde(default)]
    clientkey: Option<String>,
}

impl fmt::Debug for HuePairSuccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HuePairSuccess")
            .field("username", &"[REDACTED]")
            .field("clientkey", &"[REDACTED]")
            .field("clientkey_present", &self.clientkey.is_some())
            .finish()
    }
}

/// Failed pairing payload (`{"error":{"type":101,"description":"..."}}`).
///
/// The bridge's `address` member is deliberately not modelled: only `type` and `description`
/// are actionable here, and unknown response members are ignored by `serde`.
#[derive(Debug, Clone, Deserialize)]
struct HuePairError {
    #[serde(rename = "type", default)]
    error_type: u32,
    #[serde(default)]
    description: String,
}

/// Formats `raw` for logs with any embedded credentials, query and fragment removed.
///
/// Used by both configuration `Debug` implementations: a mistyped base URL can carry
/// `user:password@` or a token in the query string, and neither belongs in a log line.
pub(crate) fn sanitized_url(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw) else {
        return "[UNPARSEABLE URL]".to_string();
    };
    if parsed.set_username("").is_err() || parsed.set_password(None).is_err() {
        return "[REDACTED URL]".to_string();
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    parsed.to_string()
}

/// Strips control characters from a bridge-supplied description and caps its length.
fn sanitize_bridge_description(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_BRIDGE_ERROR_DESCRIPTION_LEN)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "hue bridge reported a pairing error".to_string()
    } else {
        cleaned.to_string()
    }
}

/// Replaces a non-2xx pairing response body with a status-only detail.
///
/// A bridge (or anything answering in its place) could put tokens or other sensitive content
/// in an error body, so pairing reports the status and nothing else.
fn sanitize_pairing_error(err: SdkError) -> SdkError {
    match err {
        SdkError::HttpStatus { status, .. } => SdkError::HttpStatus {
            status,
            detail: format!("hue bridge returned HTTP {status} during pairing"),
        },
        other => other,
    }
}

fn error_chain_has_tls(err: &(dyn StdError + 'static)) -> bool {
    if err.downcast_ref::<TlsError>().is_some() {
        return true;
    }
    if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
        if let Some(inner) = io_err.get_ref() {
            if inner.downcast_ref::<TlsError>().is_some() {
                return true;
            }
            let mut inner_src = inner.source();
            while let Some(next) = inner_src {
                if next.downcast_ref::<TlsError>().is_some() {
                    return true;
                }
                inner_src = next.source();
            }
        }
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("tls")
        || lower.contains("certificate")
        || lower.contains("spki pin")
        || lower.contains("handshake")
}

/// Formats a `reqwest::Error` while preserving the real TLS/connect error cause chain and
/// never leaking request URLs or query parameters.
pub(crate) fn format_reqwest_error(context: &str, err: reqwest::Error) -> SdkError {
    let sanitized = err.without_url();
    let mut parts: Vec<String> = Vec::new();
    let mut is_tls = false;

    let top = sanitized.to_string();
    if !top.is_empty() {
        parts.push(top);
    }

    let mut current: Option<&(dyn StdError + 'static)> = sanitized.source();
    while let Some(source) = current {
        if let Some(sdk_err) = source.downcast_ref::<SdkError>() {
            return match sdk_err {
                SdkError::EgressDenied(msg) => SdkError::EgressDenied(msg.clone()),
                SdkError::Tls(msg) => SdkError::Tls(msg.clone()),
                SdkError::Timeout(msg) => SdkError::Timeout(msg.clone()),
                other => SdkError::HttpTransport(format!("{context}: {other}")),
            };
        }
        if error_chain_has_tls(source) {
            is_tls = true;
        }
        let msg = source.to_string();
        if !msg.is_empty() && !parts.iter().any(|existing| existing.contains(&msg)) {
            parts.push(msg);
        }
        current = source.source();
    }

    let detail = if parts.is_empty() {
        context.to_string()
    } else {
        format!("{context}: {}", parts.join(": "))
    };

    if sanitized.is_timeout() {
        SdkError::Timeout(detail)
    } else if is_tls {
        SdkError::Tls(detail)
    } else {
        SdkError::HttpTransport(detail)
    }
}

/// Leaf certificate identity captured during an HTTPS pairing handshake.
#[derive(Debug, Clone)]
struct CapturedBridgeCert {
    spki_pin: String,
    cert_der: Vec<u8>,
}

/// Parsed fields extracted from a DER-encoded X.509 certificate.
#[derive(Debug, Clone)]
pub(crate) struct X509CertInfo {
    subject_der: Vec<u8>,
    issuer_der: Vec<u8>,
    subject_cn: Option<String>,
    issuer_cn: Option<String>,
    issuer_org: Option<String>,
    pub(crate) spki_der: Vec<u8>,
    spki_public_key_bytes: Vec<u8>,
}

/// One parsed ASN.1 DER TLV element.
struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

/// Reads one ASN.1 DER TLV element from `input`.
fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &first_len = input.get(1)?;
    let (len, header_len) = if first_len < 0x80 {
        (usize::from(first_len), 2usize)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some(DerTlv {
        tag,
        full: &input[..end],
        value: &input[header_len..end],
        rest: &input[end..],
    })
}

/// Decodes an ASN.1 DirectoryString attribute value into a Rust `String`.
fn decode_der_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        // UTF8String, PrintableString, IA5String, TeletexString
        0x0c | 0x13 | 0x16 | 0x14 => std::str::from_utf8(bytes).ok().map(str::to_string),
        // BMPString (UCS-2 / UTF-16BE)
        0x1e if bytes.len().is_multiple_of(2) => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

/// Extracts a single X.509 Name attribute (such as CN or O) from a DER `Name` SEQUENCE body.
fn extract_name_attr(name_body: &[u8], target_oid: &[u8]) -> Option<String> {
    let mut cursor = name_body;
    while !cursor.is_empty() {
        let rdn = read_der_tlv(cursor)?;
        if rdn.tag != 0x31 {
            return None;
        }
        cursor = rdn.rest;
        let mut set_cursor = rdn.value;
        while !set_cursor.is_empty() {
            let atv = read_der_tlv(set_cursor)?;
            if atv.tag != 0x30 {
                return None;
            }
            set_cursor = atv.rest;
            let oid = read_der_tlv(atv.value)?;
            if oid.tag != 0x06 {
                continue;
            }
            if oid.value == target_oid {
                let val = read_der_tlv(oid.rest)?;
                if let Some(decoded) = decode_der_string(val.tag, val.value) {
                    return Some(decoded);
                }
            }
        }
    }
    None
}

/// Parses Subject, Issuer, and SubjectPublicKeyInfo from a DER-encoded X.509 certificate.
pub(crate) fn parse_x509_cert_info(cert_der: &[u8]) -> Option<X509CertInfo> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 {
        return None;
    }
    let tbs_tlv = read_der_tlv(cert.value)?;
    if tbs_tlv.tag != 0x30 {
        return None;
    }
    let mut tbs = tbs_tlv.value;
    // Optional explicit [0] version tag.
    if tbs.first() == Some(&0xa0) {
        tbs = read_der_tlv(tbs)?.rest;
    }
    // serialNumber (INTEGER)
    let serial = read_der_tlv(tbs)?;
    if serial.tag != 0x02 {
        return None;
    }
    // signature AlgorithmIdentifier (SEQUENCE)
    let sig_alg = read_der_tlv(serial.rest)?;
    if sig_alg.tag != 0x30 {
        return None;
    }
    // issuer Name (SEQUENCE)
    let issuer = read_der_tlv(sig_alg.rest)?;
    if issuer.tag != 0x30 {
        return None;
    }
    // validity (SEQUENCE)
    let validity = read_der_tlv(issuer.rest)?;
    if validity.tag != 0x30 {
        return None;
    }
    // subject Name (SEQUENCE)
    let subject = read_der_tlv(validity.rest)?;
    if subject.tag != 0x30 {
        return None;
    }
    // subjectPublicKeyInfo (SEQUENCE)
    let spki = read_der_tlv(subject.rest)?;
    if spki.tag != 0x30 {
        return None;
    }
    // Inside SPKI: algorithm (SEQUENCE) followed by subjectPublicKey (BIT STRING).
    let spki_alg = read_der_tlv(spki.value)?;
    if spki_alg.tag != 0x30 {
        return None;
    }
    let bit_string = read_der_tlv(spki_alg.rest)?;
    if bit_string.tag != 0x03 || bit_string.value.first() != Some(&0x00) || bit_string.value.len() < 2 {
        return None;
    }

    Some(X509CertInfo {
        subject_der: subject.full.to_vec(),
        issuer_der: issuer.full.to_vec(),
        subject_cn: extract_name_attr(subject.value, OID_COMMON_NAME),
        issuer_cn: extract_name_attr(issuer.value, OID_COMMON_NAME),
        issuer_org: extract_name_attr(issuer.value, OID_ORGANIZATION_NAME),
        spki_der: spki.full.to_vec(),
        spki_public_key_bytes: bit_string.value[1..].to_vec(),
    })
}

pub(crate) fn verify_spki_signature(
    cert_der: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    sig: &[u8],
) -> Result<HandshakeSignatureValid, &'static str> {
    let info = parse_x509_cert_info(cert_der).ok_or("x509_parse_failed")?;
    let alg: &'static dyn VerificationAlgorithm = match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        SignatureScheme::RSA_PSS_SHA256 => &signature::RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RSA_PSS_SHA384 => &signature::RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RSA_PSS_SHA512 => &signature::RSA_PSS_2048_8192_SHA512,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &signature::ECDSA_P256_SHA256_ASN1,
        SignatureScheme::ECDSA_NISTP384_SHA384 => &signature::ECDSA_P384_SHA384_ASN1,
        SignatureScheme::ED25519 => &signature::ED25519,
        _ => return Err("unsupported_scheme"),
    };
    UnparsedPublicKey::new(alg, &info.spki_public_key_bytes)
        .verify(message, sig)
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|_| "signature_mismatch")
}

/// TLS certificate verification mode used during Hue bridge pairing.
#[derive(Debug)]
enum PairingTlsMode {
    /// Operator supplied a bridge CA PEM bundle, optionally combined with an expected SPKI pin
    /// and/or bridge ID.
    PinnedCa {
        inner: Arc<PinnedBridgeCertVerifier>,
        expected_pin: Option<String>,
        expected_bridge_id: Option<String>,
    },
    /// Operator supplied an expected `sha256/<base64>` SPKI pin.
    PinnedSpki {
        expected_pin: String,
        expected_bridge_id: Option<String>,
    },
    /// Trust-on-first-use Hue bridge verification matching bridge-ID CN and Hue private CA rules.
    TofuBridge { expected_bridge_id: Option<String> },
}

/// Custom `rustls` certificate verifier for Philips Hue bridge pairing.
///
/// Handles real Philips Hue BSB002 certificates (self-signed or Signify private `root-bridge`
/// CA, with leaf CN equal to the 16-hex lowercase bridge ID and no LAN IP SAN), verifies the
/// peer's cryptographic handshake signature, enforces pin stability across retries in the same
/// pairing session, and captures the leaf `sha256/<base64>` SPKI pin.
#[derive(Debug)]
struct HuePairingCertVerifier {
    mode: PairingTlsMode,
    provider: Arc<CryptoProvider>,
    captured: Arc<Mutex<Option<CapturedBridgeCert>>>,
}

impl HuePairingCertVerifier {
    fn record_or_check_pin(&self, spki_pin: String, cert_der: &[u8]) -> Result<(), TlsError> {
        let mut guard = self.captured.lock();
        if let Some(existing) = guard.as_ref() {
            if !constant_time_str_eq(&existing.spki_pin, &spki_pin) {
                return Err(TlsError::General(format!(
                    "Hue bridge certificate changed mid-pairing (was {}, now {spki_pin})",
                    existing.spki_pin
                )));
            }
            return Ok(());
        }
        *guard = Some(CapturedBridgeCert {
            spki_pin,
            cert_der: cert_der.to_vec(),
        });
        Ok(())
    }

    fn verify_bridge_cn(
        info: &X509CertInfo,
        expected_bridge_id: Option<&str>,
    ) -> Result<String, TlsError> {
        let Some(cn) = info.subject_cn.as_deref().map(str::trim) else {
            return Err(TlsError::General(
                "Hue bridge certificate is missing a Subject Common Name (CN)".to_string(),
            ));
        };
        if !is_canonical_hue_bridge_id(cn) {
            return Err(TlsError::General(format!(
                "Hue bridge certificate CN '{cn}' is not a valid 16-hex lowercase bridge ID"
            )));
        }
        if let Some(expected) = expected_bridge_id {
            if cn != expected {
                return Err(TlsError::General(format!(
                    "Hue bridge certificate CN '{cn}' does not match expected bridge ID '{expected}'"
                )));
            }
        }
        Ok(cn.to_string())
    }

    fn is_hue_bridge_issuer(info: &X509CertInfo, leaf_cn: &str) -> bool {
        // Older BSB002 firmware and test certificates: self-signed with CN == bridge ID.
        if info.issuer_der == info.subject_der || info.issuer_cn.as_deref() == Some(leaf_cn) {
            return true;
        }
        // Newer BSB002 firmware: signed by Signify's private Hue Bridge Root CA
        // (`CN=root-bridge, O=Philips Hue, C=NL` or `O=Signify`).
        if info
            .issuer_cn
            .as_deref()
            .is_some_and(|cn| cn.eq_ignore_ascii_case("root-bridge"))
        {
            return true;
        }
        info.issuer_org
            .as_deref()
            .is_some_and(|org| {
                org.eq_ignore_ascii_case("Philips Hue") || org.eq_ignore_ascii_case("Signify")
            })
    }
}

impl ServerCertVerifier for HuePairingCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let info = parse_x509_cert_info(end_entity.as_ref())
            .ok_or(TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let spki_pin = spki_pin_from_spki_der(&info.spki_der);

        match &self.mode {
            PairingTlsMode::PinnedCa {
                inner,
                expected_pin,
                expected_bridge_id,
            } => {
                let verified = inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )?;
                if let Some(expected) = expected_pin.as_deref() {
                    if !constant_time_str_eq(&spki_pin, expected) {
                        return Err(TlsError::General(format!(
                            "Hue bridge TLS SPKI pin mismatch: expected {expected}, bridge presented {spki_pin}"
                        )));
                    }
                }
                if let Some(expected) = expected_bridge_id.as_deref() {
                    let _ = Self::verify_bridge_cn(&info, Some(expected))?;
                }
                self.record_or_check_pin(spki_pin, end_entity.as_ref())?;
                Ok(verified)
            }
            PairingTlsMode::PinnedSpki {
                expected_pin,
                expected_bridge_id,
            } => {
                if !constant_time_str_eq(&spki_pin, expected_pin) {
                    return Err(TlsError::General(format!(
                        "Hue bridge TLS SPKI pin mismatch: expected {expected_pin}, bridge presented {spki_pin}"
                    )));
                }
                if let Some(expected) = expected_bridge_id.as_deref() {
                    let _ = Self::verify_bridge_cn(&info, Some(expected))?;
                }
                self.record_or_check_pin(spki_pin, end_entity.as_ref())?;
                Ok(ServerCertVerified::assertion())
            }
            PairingTlsMode::TofuBridge { expected_bridge_id } => {
                let leaf_cn = Self::verify_bridge_cn(&info, expected_bridge_id.as_deref())?;
                if !Self::is_hue_bridge_issuer(&info, &leaf_cn) {
                    return Err(TlsError::General(format!(
                        "Hue bridge certificate issuer (CN={:?}, O={:?}) is neither self-signed \
                         nor issued by the Philips Hue / Signify bridge CA",
                        info.issuer_cn, info.issuer_org
                    )));
                }
                self.record_or_check_pin(spki_pin, end_entity.as_ref())?;
                Ok(ServerCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        match verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ) {
            Ok(ok) => Ok(ok),
            Err(err) => verify_spki_signature(cert.as_ref(), dss.scheme, message, dss.signature())
                .map_err(|_| err),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        match verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ) {
            Ok(ok) => Ok(ok),
            Err(err) => {
                // RFC 8446 Section 4.4.3 CertificateVerify signed content.
                let mut content = Vec::with_capacity(64 + 34 + message.len());
                content.extend_from_slice(&[0x20u8; 64]);
                content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                content.extend_from_slice(message);
                verify_spki_signature(cert.as_ref(), dss.scheme, &content, dss.signature())
                    .map_err(|_| err)
            }
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// DNS resolver enforcing local-only [`EgressPolicy`] at connect time to defeat DNS rebinding.
pub(crate) struct LocalEgressResolver {
    policy: Arc<EgressPolicy>,
}

impl LocalEgressResolver {
    pub(crate) fn new(policy: Arc<EgressPolicy>) -> Self {
        Self { policy }
    }
}

impl Resolve for LocalEgressResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = Arc::clone(&self.policy);
        let host = name.as_str().to_string();
        Box::pin(async move {
            let clean = host.trim_matches(['[', ']']);
            let resolved: Vec<SocketAddr> = if let Ok(ip) = clean.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, 0)]
            } else {
                tokio::net::lookup_host((clean, 0))
                    .await
                    .map_err(|err| {
                        Box::new(SdkError::HttpTransport(format!(
                            "DNS lookup failed for '{host}': {err}"
                        ))) as Box<dyn StdError + Send + Sync>
                    })?
                    .collect()
            };
            let ips: Vec<IpAddr> = resolved.iter().map(SocketAddr::ip).collect();
            policy
                .check_host_and_ips(&host, &ips)
                .map_err(|err| Box::new(err) as Box<dyn StdError + Send + Sync>)?;
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Strictly validates a bridge CA/leaf PEM bundle and builds a [`PinnedBridgeCertVerifier`].
pub(crate) fn build_pinned_bridge_cert_verifier(
    pem: &[u8],
    provider: Arc<CryptoProvider>,
) -> SdkResult<PinnedBridgeCertVerifier> {
    let _ = wrath_adapter_sdk::validate_ca_pem_bundle(pem)?;
    let mut cursor = Cursor::new(pem);
    let mut roots = RootCertStore::empty();
    let mut pinned_ders: Vec<CertificateDer<'static>> = Vec::new();
    for item in rustls_pemfile::read_all(&mut cursor) {
        let item = item.map_err(|e| SdkError::Tls(format!("failed to parse CA PEM: {e}")))?;
        if let rustls_pemfile::Item::X509Certificate(der) = item {
            pinned_ders.push(der.clone());
            roots.add(der).map_err(|e| {
                SdkError::Tls(format!("CA certificate is not a valid X.509 cert: {e}"))
            })?;
        }
    }
    if pinned_ders.is_empty() {
        return Err(SdkError::Tls(
            "pinned CA PEM bundle contained zero certificates".to_string(),
        ));
    }
    PinnedBridgeCertVerifier::new(roots, pinned_ders, provider)
}

/// Hardened HTTP/HTTPS client used exclusively for the Hue link-button pairing flow.
struct PairingClient {
    client: reqwest::Client,
    egress: Arc<EgressPolicy>,
    captured: Arc<Mutex<Option<CapturedBridgeCert>>>,
}

impl PairingClient {
    async fn post_json<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        body: &Req,
    ) -> SdkResult<Resp> {
        let validated = self.egress.validate_url(url).await?;
        let response = self
            .client
            .post(validated)
            .json(body)
            .send()
            .await
            .map_err(|err| format_reqwest_error("hue pairing request failed", err))?;

        let status = response.status();
        let bytes = read_capped_pairing_body(response).await?;
        if !status.is_success() {
            return Err(SdkError::HttpStatus {
                status: status.as_u16(),
                detail: format!("hue bridge returned HTTP {} during pairing", status.as_u16()),
            });
        }
        serde_json::from_slice(&bytes)
            .map_err(|err| SdkError::Protocol(format!("invalid Hue pairing JSON response: {err}")))
    }

    fn captured_cert(&self) -> Option<CapturedBridgeCert> {
        self.captured.lock().clone()
    }
}

async fn read_capped_pairing_body(mut response: reqwest::Response) -> SdkResult<Vec<u8>> {
    if let Some(content_len) = response.content_length() {
        let len_usize = usize::try_from(content_len).unwrap_or(usize::MAX);
        if len_usize > MAX_PAIRING_RESPONSE_BYTES {
            return Err(SdkError::PayloadTooLarge {
                limit: MAX_PAIRING_RESPONSE_BYTES,
                actual: Some(len_usize),
            });
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format_reqwest_error("failed reading Hue pairing response body", err))?
    {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > MAX_PAIRING_RESPONSE_BYTES {
            return Err(SdkError::PayloadTooLarge {
                limit: MAX_PAIRING_RESPONSE_BYTES,
                actual: Some(next_len),
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Pairs with a Hue bridge using the link-button flow, without external cancellation.
///
/// Prefer [`pair_hue_bridge_with_shutdown`] inside a supervisor so a stopping Adapter can
/// abort an in-flight pairing promptly.
pub async fn pair_hue_bridge(config: HuePairingConfig) -> SdkResult<HueCredentials> {
    // The sender must outlive the await: a dropped watch sender would make
    // `shutdown.changed()` resolve immediately and look like a cancellation.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let result = pair_hue_bridge_with_shutdown(config, shutdown_rx).await;
    drop(shutdown_tx);
    result
}

/// Pairs with a Hue bridge while honouring a caller `shutdown` signal.
///
/// The bridge must be reachable over the configured local CIDRs only, the caller must press the
/// link button within `config.timeout`, and a `true` on `shutdown` aborts the wait immediately
/// with [`SdkError::Disconnected`].
pub async fn pair_hue_bridge_with_shutdown(
    config: HuePairingConfig,
    mut shutdown: watch::Receiver<bool>,
) -> SdkResult<HueCredentials> {
    config.validate()?;
    let parsed_base = config.parse_base_url()?;
    // Deriving the request URL from the validated origin means a path/query smuggled into
    // `base_url` cannot retarget the pairing request.
    let pair_url = parsed_base
        .join("/api")
        .map_err(|e| SdkError::InvalidUrl(e.to_string()))?;
    // A deadline is computed with a checked add: `Instant + Duration` panics on overflow, and
    // `Duration::MAX` is a perfectly type-correct configuration.
    let deadline = Instant::now()
        .checked_add(config.timeout)
        .ok_or_else(|| SdkError::Protocol("hue pairing timeout overflow".to_string()))?;
    let http = build_pairing_client(&config)?;

    let body = HuePairRequest {
        devicetype: &config.devicetype,
        generateclientkey: config.generate_client_key.then_some(true),
    };
    let mut attempts: usize = 0;

    loop {
        if *shutdown.borrow() {
            return Err(SdkError::Disconnected(PAIRING_CANCELLED_MSG.to_string()));
        }
        if config.max_attempts.is_some_and(|max| attempts >= max) {
            return Err(SdkError::handler(
                "hue_pairing_max_attempts",
                format!(
                    "Hue bridge link button was not pressed within {attempts} pairing attempts"
                ),
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(SdkError::Timeout(LINK_BUTTON_TIMEOUT_MSG.to_string()));
        }

        // Counted before the request is raced: an attempt that shutdown interrupts has still
        // been started, so `max_attempts` can never be exceeded by a cancelled in-flight call.
        attempts += 1;

        // Every attempt is bounded by both the per-request client timeout and the deadline.
        let attempt = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() {
                    return Err(SdkError::Disconnected(PAIRING_CANCELLED_MSG.to_string()));
                }
                // A signal arrived; the loop head re-reads the flag and returns when it is set.
                continue;
            }
            result = tokio::time::timeout(remaining, http.post_json::<_, Vec<HuePairResponseItem>>(pair_url.as_str(), &body)) => result,
        };

        let items = match attempt {
            Ok(Ok(items)) => items,
            Ok(Err(err)) => return Err(sanitize_pairing_error(err)),
            Err(_elapsed) => return Err(SdkError::Timeout(LINK_BUTTON_TIMEOUT_MSG.to_string())),
        };

        if items.is_empty() {
            return Err(SdkError::Protocol(
                "Hue bridge returned an empty pairing response array".to_string(),
            ));
        }

        let mut link_button_pending = false;
        for item in &items {
            if let Some(err) = &item.error {
                if err.error_type == HUE_ERR_LINK_BUTTON_NOT_PRESSED {
                    link_button_pending = true;
                    continue;
                }
                // Any other bridge error is terminal: retrying cannot fix it.
                return Err(SdkError::handler(
                    format!("hue_pairing_error_{}", err.error_type),
                    sanitize_bridge_description(&err.description),
                ));
            }
            if let Some(success) = &item.success {
                let application_key = success.username.trim();
                if application_key.is_empty() {
                    // A `success` envelope without a key is a broken bridge response, not a
                    // "press the button again" hint: polling would only hide the fault.
                    return Err(SdkError::Protocol(
                        "Hue bridge reported pairing success without an application key"
                            .to_string(),
                    ));
                }
                // Hue returns `clientkey` when it was requested; an empty or absent value is
                // accepted as "no entertainment key" rather than failing a usable pairing.
                let client_key = success
                    .clientkey
                    .as_deref()
                    .map(str::trim)
                    .filter(|key| !key.is_empty())
                    .map(str::to_string);
                let mut creds = HueCredentials::new(application_key, client_key);
                if let Some(captured) = http.captured_cert() {
                    creds.trust = CredentialTrust::Captured {
                        pin: captured.spki_pin,
                        cert_pem: cert_der_to_pem(&captured.cert_der),
                    };
                }
                return Ok(creds);
            }
        }

        if !link_button_pending {
            return Err(SdkError::Protocol(
                "Hue bridge pairing response contained neither success nor error".to_string(),
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(SdkError::Timeout(LINK_BUTTON_TIMEOUT_MSG.to_string()));
        }
        if wait_for_poll_or_shutdown(&mut shutdown, config.poll_interval.min(remaining)).await {
            return Err(SdkError::Disconnected(PAIRING_CANCELLED_MSG.to_string()));
        }
    }
}

/// Builds the hardened pairing client: local-only egress, bounded timeouts, and Hue bridge TLS
/// certificate verification (pinned CA PEM, pinned SPKI, or trust-on-first-use bridge CN check).
fn build_pairing_client(config: &HuePairingConfig) -> SdkResult<PairingClient> {
    let connect_timeout = config
        .poll_interval
        .max(MIN_PAIRING_CONNECT_TIMEOUT)
        .min(config.timeout);
    let egress = Arc::new(EgressPolicy::local_only(config.allowed_cidrs.clone()));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let captured = Arc::new(Mutex::new(None));

    let expected_bridge_id = config
        .bridge_id
        .as_deref()
        .map(normalize_hue_bridge_id)
        .transpose()?;
    let expected_pin = config
        .tls_spki_pin
        .as_deref()
        .map(validate_spki_pin)
        .transpose()?;

    let mode = if let Some(pem) = &config.pinned_ca_pem {
        let verifier = build_pinned_bridge_cert_verifier(pem, Arc::clone(&provider))?;
        PairingTlsMode::PinnedCa {
            inner: Arc::new(verifier),
            expected_pin,
            expected_bridge_id,
        }
    } else if let Some(expected_pin) = expected_pin {
        PairingTlsMode::PinnedSpki {
            expected_pin,
            expected_bridge_id,
        }
    } else {
        PairingTlsMode::TofuBridge { expected_bridge_id }
    };

    let verifier = Arc::new(HuePairingCertVerifier {
        mode,
        provider: Arc::clone(&provider),
        captured: Arc::clone(&captured),
    });

    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SdkError::Tls(format!("TLS protocol version setup failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(connect_timeout)
        .timeout(config.timeout)
        .dns_resolver(Arc::new(LocalEgressResolver::new(Arc::clone(&egress))))
        .use_preconfigured_tls(tls_config)
        .build()
        .map_err(|err| format_reqwest_error("failed to construct Hue pairing client", err))?;

    Ok(PairingClient {
        client,
        egress,
        captured,
    })
}

/// Sleeps for `wait`, returning `true` as soon as the caller asks to shut down.
async fn wait_for_poll_or_shutdown(shutdown: &mut watch::Receiver<bool>, wait: Duration) -> bool {
    // `wait` is clamped to the pairing deadline before it gets here; the checked add only keeps
    // a pathological `Duration` from panicking instead of letting the deadline fire.
    let Some(wake_at) = Instant::now().checked_add(wait) else {
        return false;
    };
    loop {
        if *shutdown.borrow() {
            return true;
        }
        let remaining = wake_at.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        // A shutdown signal or the elapsed sleep both fall through to the loop head, which
        // re-reads the flag; a closed channel counts as a cancellation.
        let channel_closed = tokio::select! {
            biased;
            changed = shutdown.changed() => changed.is_err(),
            _ = tokio::time::sleep(remaining) => false,
        };
        if channel_closed {
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid_and_matches_documented_baseline() {
        let config = HuePairingConfig::new("https://127.0.0.1:8443/");
        config
            .validate()
            .expect("default pairing config should validate");
        assert_eq!(config.base_url, "https://127.0.0.1:8443");
        assert_eq!(config.devicetype, DEFAULT_PAIRING_DEVICETYPE);
        assert!(config.generate_client_key);
        assert_eq!(config.poll_interval, Duration::from_secs(1));
        assert_eq!(config.timeout, Duration::from_secs(30));
        assert_eq!(config.max_attempts, None);
        assert_eq!(config.allowed_cidrs.len(), DEFAULT_LOCAL_CIDRS.len());
        assert!(!config.allow_insecure_http);
        assert_eq!(config.bridge_id, None);
        assert_eq!(config.tls_spki_pin, None);
    }

    #[test]
    fn devicetype_validation_rejects_malformed_values() {
        let base = HuePairingConfig::new("https://127.0.0.1");
        for bad in [
            "",
            "wrath",
            "wrath#",
            "#adapter",
            "wrath adapter#instance",
            "wrath#adapter-name-that-is-way-too-long",
            "app-name-that-is-way-too-long#instance",
            "wrath#adapter\u{7}",
        ] {
            assert!(
                base.clone().with_devicetype(bad).validate().is_err(),
                "devicetype {bad:?} should be rejected"
            );
        }
        assert!(base
            .clone()
            .with_devicetype("wrath#adapter")
            .validate()
            .is_ok());
        assert!(base
            .with_devicetype("twenty-char-long-app#instance")
            .validate()
            .is_ok());
    }

    #[test]
    fn zero_durations_and_zero_attempts_are_rejected() {
        let base = HuePairingConfig::new("https://127.0.0.1");
        assert!(base
            .clone()
            .with_timeout(Duration::ZERO)
            .validate()
            .is_err());
        assert!(base
            .clone()
            .with_poll_interval(Duration::ZERO)
            .validate()
            .is_err());
        assert!(base.clone().with_max_attempts(Some(0)).validate().is_err());
        assert!(base.clone().with_max_attempts(Some(1)).validate().is_ok());
        assert!(base.clone().with_max_attempts(None).validate().is_ok());

        let empty_url = HuePairingConfig::new("   ");
        assert!(empty_url.validate().is_err());
        let spaced_url = HuePairingConfig::new("http://127.0.0.1:80 /api");
        assert!(spaced_url.validate().is_err());
    }

    #[test]
    fn bridge_id_and_spki_pin_validation_accept_canonical_and_reject_invalid() {
        let base = HuePairingConfig::new("https://127.0.0.1");
        assert!(base
            .clone()
            .with_bridge_id("001788FFFE123456")
            .validate()
            .is_ok());
        assert!(base
            .clone()
            .with_bridge_id("not-a-bridge")
            .validate()
            .is_err());
        assert!(base.clone().with_bridge_id("001788").validate().is_err());

        let valid_pin = format!(
            "sha256/{}",
            base64::engine::general_purpose::STANDARD.encode([0xabu8; 32])
        );
        assert!(base
            .clone()
            .with_tls_spki_pin(valid_pin)
            .validate()
            .is_ok());
        assert!(base
            .clone()
            .with_tls_spki_pin("sha256/not-base64!!!")
            .validate()
            .is_err());
        assert!(base
            .with_tls_spki_pin("md5/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .validate()
            .is_err());
    }

    #[test]
    fn captured_trust_derives_the_pin_and_never_mixes_different_keys() {
        let (der, _) = self_signed_bridge_cert("001788fffe123456");
        let pem = cert_der_to_pem(&der);
        let pin = spki_pin_from_cert_der(&der).unwrap();
        let creds = HueCredentials::new("key", None);
        assert_eq!(creds.clone().with_captured_cert_pem(b"bad".to_vec()), creds);
        let captured = creds.with_captured_cert_pem(pem.clone());
        assert_eq!(captured.tls_spki_pin(), Some(pin.as_str()));
        assert_eq!(captured.captured_cert_pem(), Some(pem.as_slice()));
        assert_eq!(captured.clone().with_tls_spki_pin(&pin), captured);
        let other = spki_pin_from_spki_der(b"other");
        let replaced = captured.with_tls_spki_pin(&other).with_captured_cert_pem(pem);
        assert_eq!(replaced.tls_spki_pin(), Some(other.as_str()));
        assert_eq!(replaced.captured_cert_pem(), None);
        assert!(HuePairingConfig::new("http://127.0.0.1")
            .with_tls_spki_pin(pin)
            .validate()
            .is_err());
    }

    #[test]
    fn credentials_debug_never_prints_either_key() {
        let creds = HueCredentials::new(
            "app-key-should-not-print",
            Some("client-key-should-not-print".to_string()),
        );
        let rendered = format!("{creds:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("client_key_present: true"));
        assert!(!rendered.contains("app-key-should-not-print"));
        assert!(!rendered.contains("client-key-should-not-print"));
        assert_eq!(creds.application_key(), "app-key-should-not-print");
        assert_eq!(creds.client_key(), Some("client-key-should-not-print"));

        let without_client = HueCredentials::new("only-app-key", None);
        let rendered = format!("{without_client:?}");
        assert!(rendered.contains("client_key_present: false"));
        assert!(!rendered.contains("only-app-key"));
    }

    #[test]
    fn adapter_config_is_built_from_credentials() {
        let creds = HueCredentials::new("paired-app-key", None);
        let config = creds.into_adapter_config("https://127.0.0.1:8443");
        assert_eq!(config.base_url, "https://127.0.0.1:8443");
        assert_eq!(config.application_key, "paired-app-key");
        assert!(!format!("{config:?}").contains("paired-app-key"));
    }

    #[test]
    fn url_smuggling_targets_are_rejected() {
        for bad in [
            "http://127.0.0.1:2375/containers/x/kill?",
            "http://127.0.0.1:8080/foo#",
            "http://user:pass@127.0.0.1:8080",
            "https://127.0.0.1/extra/path",
            "http://127.0.0.1:8080?bridge=1",
            "http://127.0.0.1:8080#fragment",
            "ftp://127.0.0.1:21",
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
    fn cleartext_http_requires_loopback_or_explicit_opt_in() {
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
        assert!(HuePairingConfig::new("http://[::1]:8080")
            .validate()
            .is_ok());
        assert!(HuePairingConfig::new("http://localhost:8080")
            .validate()
            .is_ok());

        assert!(HuePairingConfig::new("http://192.168.1.50")
            .with_allow_insecure_http(true)
            .validate()
            .is_ok());
    }

    #[test]
    fn non_local_allowed_cidrs_are_rejected() {
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "8.8.8.0/24",
            "10.0.0.0/7",
            "172.16.0.0/11",
            "192.168.1.0/33",
            "not-a-cidr",
        ] {
            let err = HuePairingConfig::new("https://127.0.0.1")
                .with_allowed_cidrs([bad])
                .validate()
                .expect_err("a non-local CIDR must be rejected");
            assert!(
                matches!(err, SdkError::EgressDenied(_)),
                "{bad:?} produced {err:?}"
            );
        }

        let empty = HuePairingConfig::new("https://127.0.0.1")
            .with_allowed_cidrs(Vec::<String>::new())
            .validate();
        assert!(
            matches!(empty, Err(SdkError::EgressDenied(_))),
            "an empty CIDR list must be rejected, got {empty:?}"
        );

        assert!(HuePairingConfig::new("https://127.0.0.1")
            .with_allowed_cidrs(["10.0.0.0/8", "fd00::/8", "::1/128", "127.0.0.0/8"])
            .validate()
            .is_ok());
    }

    #[test]
    fn sub_minimum_poll_interval_is_rejected() {
        let too_fast = HuePairingConfig::new("https://127.0.0.1")
            .with_poll_interval(Duration::from_millis(4))
            .validate()
            .expect_err("a poll interval below the minimum must be rejected");
        assert!(
            matches!(too_fast, SdkError::Protocol(_)),
            "got {too_fast:?}"
        );

        assert!(HuePairingConfig::new("https://127.0.0.1")
            .with_poll_interval(MIN_PAIRING_POLL_INTERVAL)
            .validate()
            .is_ok());
    }

    #[tokio::test]
    async fn pairing_timeout_overflow_fails_cleanly_without_panicking() {
        let err = pair_hue_bridge(
            HuePairingConfig::new("http://127.0.0.1:1").with_timeout(Duration::MAX),
        )
        .await
        .expect_err("a Duration::MAX timeout must fail as an overflow");
        assert!(matches!(err, SdkError::Protocol(_)), "got {err:?}");
    }

    #[test]
    fn pairing_config_debug_redacts_userinfo_and_pinned_pem() {
        let config = HuePairingConfig::new("https://bridge-user:bridge-pass@127.0.0.1:8443")
            .with_pinned_ca_pem(
                b"-----BEGIN CERTIFICATE-----\nprivate-pem-body\n-----END CERTIFICATE-----\n"
                    .to_vec(),
            );
        let rendered = format!("{config:?}");
        assert!(rendered.contains("pinned_ca_pem_set: true"));
        assert!(rendered.contains("allow_insecure_http: false"));
        assert!(!rendered.contains("bridge-user"));
        assert!(!rendered.contains("bridge-pass"));
        assert!(!rendered.contains("private-pem-body"));
    }

    #[test]
    fn pairing_response_debug_redacts_issued_keys() {
        let success = HuePairSuccess {
            username: "issued-application-key".to_string(),
            clientkey: Some("issued-client-key".to_string()),
        };
        let rendered = format!("{success:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("clientkey_present: true"));
        assert!(!rendered.contains("issued-application-key"));
        assert!(!rendered.contains("issued-client-key"));
    }

    fn self_signed_bridge_cert(cn: &str) -> (Vec<u8>, Vec<u8>) {
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let key_pair = rcgen::KeyPair::generate().expect("generate key");
        let cert = params
            .self_signed(&key_pair)
            .expect("generate self-signed bridge cert");
        (cert.der().to_vec(), key_pair.serialize_der())
    }

    fn signify_ca_signed_bridge_cert(cn: &str) -> (Vec<Vec<u8>>, Vec<u8>) {
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "root-bridge");
        ca_params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Philips Hue");
        let ca_key = rcgen::KeyPair::generate().expect("generate ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("sign ca cert");

        let mut leaf_params = rcgen::CertificateParams::default();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Philips Hue");
        let leaf_key = rcgen::KeyPair::generate().expect("generate leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .expect("sign leaf cert");
        (
            vec![leaf_cert.der().to_vec(), ca_cert.der().to_vec()],
            leaf_key.serialize_der(),
        )
    }

    async fn start_https_pairing_server(
        cert_chain_der: Vec<Vec<u8>>,
        key_der: Vec<u8>,
        response_body: &'static str,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs: Vec<CertificateDer<'static>> = cert_chain_der
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let key = rustls_pki_types::PrivateKeyDer::try_from(key_der).expect("private key der");
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response_body.len(),
                        response_body
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        format!("https://{addr}")
    }

    #[tokio::test]
    async fn tofu_https_pairing_with_bridge_cn_cert_succeeds_and_captures_spki_pin() {
        let (cert_der, key_der) = self_signed_bridge_cert("001788fffe123456");
        let expected_pin = spki_pin_from_cert_der(&cert_der).expect("compute expected spki pin");
        let url = start_https_pairing_server(
            vec![cert_der],
            key_der,
            r#"[{"success":{"username":"real-bridge-key","clientkey":"AABBCC"}}]"#,
        )
        .await;

        let creds = pair_hue_bridge(
            HuePairingConfig::new(url.clone())
                .with_bridge_id("001788FFFE123456")
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect("pairing against self-signed bridge-CN cert must succeed via TOFU");

        assert_eq!(creds.application_key(), "real-bridge-key");
        assert_eq!(creds.client_key(), Some("AABBCC"));
        assert_eq!(creds.tls_spki_pin(), Some(expected_pin.as_str()));
        assert!(creds.captured_cert_pem().is_some());

        // Pairing again with the captured SPKI pin must also succeed.
        let pinned_creds = pair_hue_bridge(
            HuePairingConfig::new(url.clone())
                .with_tls_spki_pin(expected_pin)
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect("pairing with captured SPKI pin must succeed");
        assert_eq!(pinned_creds.application_key(), "real-bridge-key");

        // Pairing with a mismatched SPKI pin must fail with a clear TLS cause.
        let wrong_pin = format!(
            "sha256/{}",
            base64::engine::general_purpose::STANDARD.encode([0x11u8; 32])
        );
        let pin_err = pair_hue_bridge(
            HuePairingConfig::new(url)
                .with_tls_spki_pin(wrong_pin)
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect_err("wrong SPKI pin must be rejected");
        assert!(
            matches!(pin_err, SdkError::Tls(_)),
            "expected SdkError::Tls, got {pin_err:?}"
        );
        assert!(
            pin_err.to_string().contains("SPKI pin mismatch"),
            "TLS pin error must preserve cause, got: {pin_err}"
        );
    }

    #[tokio::test]
    async fn tofu_https_pairing_with_signify_ca_signed_bridge_cert_succeeds() {
        let (chain, key_der) = signify_ca_signed_bridge_cert("ecb5fafffe654321");
        let expected_pin = spki_pin_from_cert_der(&chain[0]).expect("compute leaf spki pin");
        let url = start_https_pairing_server(
            chain,
            key_der,
            r#"[{"success":{"username":"signify-bridge-key"}}]"#,
        )
        .await;

        let creds = pair_hue_bridge(
            HuePairingConfig::new(url)
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect("pairing against Signify CA signed bridge cert must succeed");

        assert_eq!(creds.application_key(), "signify-bridge-key");
        assert_eq!(creds.tls_spki_pin(), Some(expected_pin.as_str()));
    }

    #[tokio::test]
    async fn tofu_https_pairing_rejects_mismatched_or_non_bridge_cn_with_clear_tls_cause() {
        let (cert_der, key_der) = self_signed_bridge_cert("001788fffeaaaaaa");
        let url = start_https_pairing_server(
            vec![cert_der],
            key_der,
            r#"[{"success":{"username":"should-never-pair"}}]"#,
        )
        .await;

        let mismatch_err = pair_hue_bridge(
            HuePairingConfig::new(url)
                .with_bridge_id("001788fffebbbbbb")
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect_err("mismatched bridge ID CN must be rejected");

        let rendered = mismatch_err.to_string();
        assert!(
            matches!(mismatch_err, SdkError::Tls(_)),
            "expected SdkError::Tls, got {mismatch_err:?}"
        );
        assert!(
            rendered.contains("001788fffeaaaaaa") && rendered.contains("001788fffebbbbbb"),
            "TLS error must explain the CN mismatch instead of collapsing to 'error sending request': {rendered}"
        );

        // Non-bridge CN must also be rejected even without an explicit bridge_id.
        let (bad_cert, bad_key) = self_signed_bridge_cert("evil.example.com");
        let bad_url = start_https_pairing_server(
            vec![bad_cert],
            bad_key,
            r#"[{"success":{"username":"should-never-pair"}}]"#,
        )
        .await;
        let bad_cn_err = pair_hue_bridge(
            HuePairingConfig::new(bad_url)
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect_err("non-bridge CN must be rejected");

        assert!(
            matches!(bad_cn_err, SdkError::Tls(_)),
            "expected SdkError::Tls, got {bad_cn_err:?}"
        );
        assert!(
            bad_cn_err.to_string().contains("evil.example.com"),
            "TLS error must preserve the bad CN cause, got: {bad_cn_err}"
        );
    }

    #[tokio::test]
    async fn format_reqwest_error_preserves_connect_cause_without_leaking_url() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let closed_addr = listener.local_addr().expect("local_addr");
        drop(listener);

        let err = pair_hue_bridge(
            HuePairingConfig::new(format!("https://{closed_addr}"))
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(2)),
        )
        .await
        .expect_err("connecting to a closed port must fail");

        let msg = err.to_string();
        assert!(
            matches!(err, SdkError::HttpTransport(_)),
            "expected HttpTransport, got {err:?}"
        );
        assert!(
            msg.to_ascii_lowercase().contains("connect")
                || msg.to_ascii_lowercase().contains("refused"),
            "connect error must include underlying cause instead of bare 'error sending request', got: {msg}"
        );
        assert!(
            !msg.contains(&format!("https://{closed_addr}/api")),
            "error must not leak the request URL: {msg}"
        );
    }

    #[tokio::test]
    async fn pinned_ca_pairing_enforces_bridge_id_and_spki_pin() {
        let (cert_der, key_der) = self_signed_bridge_cert("001788fffe112233");
        let cert_pem = cert_der_to_pem(&cert_der);
        let expected_pin = spki_pin_from_cert_der(&cert_der).expect("compute spki pin");
        let wrong_pin = format!(
            "sha256/{}",
            base64::engine::general_purpose::STANDARD.encode([0x22u8; 32])
        );
        let url = start_https_pairing_server(
            vec![cert_der],
            key_der,
            r#"[{"success":{"username":"pinned-ca-key"}}]"#,
        )
        .await;

        // Pinned CA + matching bridge ID + matching SPKI pin succeeds.
        let creds = pair_hue_bridge(
            HuePairingConfig::new(url.clone())
                .with_pinned_ca_pem(cert_pem.clone())
                .with_bridge_id("001788FFFE112233")
                .with_tls_spki_pin(expected_pin.clone())
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect("pinned CA + matching bridge_id + matching SPKI pin must succeed");
        assert_eq!(creds.application_key(), "pinned-ca-key");
        assert_eq!(creds.tls_spki_pin(), Some(expected_pin.as_str()));

        // Pinned CA + mismatched bridge ID must be rejected.
        let id_err = pair_hue_bridge(
            HuePairingConfig::new(url.clone())
                .with_pinned_ca_pem(cert_pem.clone())
                .with_bridge_id("001788fffe999999")
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect_err("pinned CA with mismatched bridge_id must be rejected");
        assert!(
            matches!(id_err, SdkError::Tls(_)),
            "expected SdkError::Tls, got {id_err:?}"
        );
        assert!(
            id_err.to_string().contains("001788fffe112233")
                && id_err.to_string().contains("001788fffe999999"),
            "error must report the bridge ID mismatch, got: {id_err}"
        );

        // Pinned CA + mismatched SPKI pin must be rejected.
        let pin_err = pair_hue_bridge(
            HuePairingConfig::new(url.clone())
                .with_pinned_ca_pem(cert_pem.clone())
                .with_tls_spki_pin(wrong_pin.clone())
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect_err("pinned CA with mismatched SPKI pin must be rejected");
        assert!(
            matches!(pin_err, SdkError::Tls(_)),
            "expected SdkError::Tls, got {pin_err:?}"
        );
        assert!(
            pin_err.to_string().contains("SPKI pin mismatch"),
            "error must report the SPKI pin mismatch, got: {pin_err}"
        );

        // Pinned CA + matching bridge ID + mismatched SPKI pin must also be rejected.
        let combo_err = pair_hue_bridge(
            HuePairingConfig::new(url)
                .with_pinned_ca_pem(cert_pem)
                .with_bridge_id("001788fffe112233")
                .with_tls_spki_pin(wrong_pin)
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_secs(5)),
        )
        .await
        .expect_err("pinned CA with matching bridge_id but mismatched SPKI pin must be rejected");
        assert!(
            matches!(combo_err, SdkError::Tls(_)),
            "expected SdkError::Tls, got {combo_err:?}"
        );
        assert!(
            combo_err.to_string().contains("SPKI pin mismatch"),
            "error must report the SPKI pin mismatch, got: {combo_err}"
        );
    }
}