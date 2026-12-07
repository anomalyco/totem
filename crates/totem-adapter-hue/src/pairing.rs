//! Clean-room Philips Hue Link-Button Pairing flow.
//!
//! A Hue bridge only issues a new `hue-application-key` while its physical link button
//! is pressed, and the official local pairing endpoint (`POST /api`) answers with a
//! `type: 101` error until then. This module owns that exchange end to end:
//!
//! 1. validate the [`HuePairingConfig`] (bare HTTPS origin by default, strictly local CIDRs),
//! 2. build a hardened [`HttpClient`] that is *always* pinned to
//!    [`EgressPolicy::local_only`] (pairing must never become an SSRF window),
//! 3. poll `POST {base_url}/api` with the requested `devicetype` until the bridge returns
//!    a `success.username`, the deadline expires, the attempt budget runs out, or the
//!    caller's shutdown signal fires,
//! 4. hand back [`HueCredentials`] whose `Debug` output redacts both keys.
//!
//! Every wait is bounded by the remaining pairing deadline, and the sleep between polls
//! races the shutdown signal, so cancellation is immediate rather than poll-interval-late.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::Instant;
use totem_adapter_sdk::{EgressPolicy, HttpClient, HttpClientConfig, SdkError, SdkResult};
use totem_adapter_sdk::totem_core::is_strictly_local_cidr;
use url::Url;

use crate::{HueAdapterConfig, DEFAULT_LOCAL_CIDRS};

/// `devicetype` sent when pairing: `<app name>#<instance name>`.
///
/// The `totem#adapter` form keeps the generated key clearly attributable to this Adapter
/// in the bridge's own application list.
pub const DEFAULT_PAIRING_DEVICETYPE: &str = "totem#adapter";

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

/// Maximum accepted length of a Hue `devicetype` value.
const MAX_DEVICETYPE_LEN: usize = 40;
/// Maximum accepted length of the application-name half of a `devicetype`.
const MAX_APP_NAME_LEN: usize = 20;
/// Maximum accepted length of the instance-name half of a `devicetype`.
const MAX_INSTANCE_NAME_LEN: usize = 19;

/// Minimum connect timeout used while polling a link button.
const MIN_PAIRING_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);

/// Message returned when the deadline passes without a successful pairing.
const LINK_BUTTON_TIMEOUT_MSG: &str =
    "Hue bridge link button was not pressed before pairing timeout";
/// Message returned when the caller's shutdown signal cancels pairing.
const PAIRING_CANCELLED_MSG: &str = "Hue pairing cancelled by shutdown";

/// Fresh copy of [`DEFAULT_LOCAL_CIDRS`] as owned strings.
fn default_local_cidrs() -> Vec<String> {
    DEFAULT_LOCAL_CIDRS
        .iter()
        .map(|cidr| (*cidr).to_string())
        .collect()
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
    /// `devicetype` requested from the bridge, `"totem#adapter"` by default.
    pub devicetype: String,
    /// Whether the bridge should also return a `clientkey` (entertainment streaming key).
    pub generate_client_key: bool,
    /// Local CIDRs pairing may reach; defaults to [`DEFAULT_LOCAL_CIDRS`].
    pub allowed_cidrs: Vec<String>,
    /// Optional bridge CA certificate in PEM format, pinning TLS trust to it alone.
    pub pinned_ca_pem: Option<Vec<u8>>,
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
            .field("pinned_ca_pem_set", &self.pinned_ca_pem.is_some())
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
            pinned_ca_pem: None,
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

    /// Pins TLS trust strictly to the supplied bridge CA certificate in PEM format.
    pub fn with_pinned_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.pinned_ca_pem = Some(pem.into());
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
        let _ = self.parse_base_url()?;
        validate_local_cidrs(&self.allowed_cidrs)?;
        validate_devicetype(&self.devicetype)?;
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
/// [`totem_adapter_sdk::totem_core::is_strictly_local_cidr`] is the same predicate
/// `totem_adapter_sdk::totem_core::validate_sandbox_capabilities` applies to a manifest. A wide or public entry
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

/// Application key plus optional entertainment `clientkey` issued by a Hue bridge.
///
/// Both values are credentials. The hand-written [`fmt::Debug`] implementation redacts them so
/// they can never leak through logs, `tracing` fields, or a panic message that prints the struct.
#[derive(Clone, PartialEq, Eq)]
pub struct HueCredentials {
    application_key: String,
    client_key: Option<String>,
}

impl HueCredentials {
    /// Creates credentials from an application key and an optional `clientkey`.
    pub fn new(application_key: impl Into<String>, client_key: Option<String>) -> Self {
        Self {
            application_key: application_key.into(),
            client_key,
        }
    }

    /// Returns the `hue-application-key` used for authenticated CLIP v2 requests.
    pub fn application_key(&self) -> &str {
        &self.application_key
    }

    /// Returns the entertainment `clientkey`, when the bridge issued one.
    pub fn client_key(&self) -> Option<&str> {
        self.client_key.as_deref()
    }

    /// Builds a [`HueAdapterConfig`] for the bridge these credentials were issued by.
    ///
    /// Takes `&self` because callers commonly keep the paired credentials around (for a later
    /// re-pair, or for entertainment-streaming work) while the Adapter runs.
    #[allow(clippy::wrong_self_convention)]
    pub fn into_adapter_config(&self, base_url: impl Into<String>) -> HueAdapterConfig {
        HueAdapterConfig::new(base_url, self.application_key.clone())
    }
}

impl fmt::Debug for HueCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HueCredentials")
            .field("application_key", &"[REDACTED]")
            .field("client_key", &"[REDACTED]")
            .field("client_key_present", &self.client_key.is_some())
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
/// [`HttpClient`] previews the first bytes of a failing response in `SdkError::HttpStatus`;
/// a bridge (or anything answering in its place) could put tokens or other sensitive content
/// there, so pairing reports the status and nothing else.
fn sanitize_pairing_error(err: SdkError) -> SdkError {
    match err {
        SdkError::HttpStatus { status, .. } => SdkError::HttpStatus {
            status,
            detail: format!("hue bridge returned HTTP {status} during pairing"),
        },
        other => other,
    }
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
                return Ok(HueCredentials::new(application_key, client_key));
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

/// Builds the hardened pairing client: local-only egress, bounded timeouts, optional CA pinning.
fn build_pairing_client(config: &HuePairingConfig) -> SdkResult<HttpClient> {
    let connect_timeout = config
        .poll_interval
        .max(MIN_PAIRING_CONNECT_TIMEOUT)
        .min(config.timeout);
    let mut http_cfg =
        HttpClientConfig::new(EgressPolicy::local_only(config.allowed_cidrs.clone()))
            .connect_timeout(connect_timeout)
            .request_timeout(config.timeout);
    if let Some(pem) = &config.pinned_ca_pem {
        let pem_str = std::str::from_utf8(pem)
            .map_err(|e| SdkError::Tls(format!("pinned CA PEM must be valid UTF-8: {e}")))?;
        if !pem_str.contains("-----BEGIN CERTIFICATE-----") {
            return Err(SdkError::Tls(
                "pinned CA PEM is missing a CERTIFICATE block".to_string(),
            ));
        }
        http_cfg = http_cfg.pin_local_ca_pem(pem.clone())?;
    }
    HttpClient::new(http_cfg)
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
    }

    #[test]
    fn devicetype_validation_rejects_malformed_values() {
        let base = HuePairingConfig::new("https://127.0.0.1");
        for bad in [
            "",
            "totem",
            "totem#",
            "#adapter",
            "totem adapter#instance",
            "totem#adapter-name-that-is-way-too-long",
            "app-name-that-is-way-too-long#instance",
            "totem#adapter\u{7}",
        ] {
            assert!(
                base.clone().with_devicetype(bad).validate().is_err(),
                "devicetype {bad:?} should be rejected"
            );
        }
        assert!(base
            .clone()
            .with_devicetype("totem#adapter")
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
}
