//! The hub's front door: which requests reach the API and the web app at all, and the headers
//! every answer carries.
//!
//! **Which names the hub answers to.** A web page on the internet can point a name it owns at
//! `127.0.0.1` (DNS rebinding); the person's browser then treats the hub as that page's own
//! origin. The browser still sends the attacker's name in `Host`, so the hub answers only when
//! `Host` is one it is known by:
//!
//! - `localhost` and names under `.localhost` (browsers resolve these to this computer
//!   themselves, never through DNS);
//! - an address written as numbers, such as `127.0.0.1`, `[::1]` or `192.168.1.20` (nobody can
//!   point an address at the hub: it already is one);
//! - the names the owner lists in `allowed_hosts`.
//!
//! Anything else gets a short refusal that says how to allow the name. A request target in
//! absolute form (`GET http://name/...`) must name an allowed host too, and a request with no
//! `Host` or with two is refused.
//!
//! **Changes from other sites.** A request that changes something (any method but `GET`,
//! `HEAD` and `OPTIONS`) is refused when it carries an `Origin` that is not the hub's own:
//! the same origin as the request, a listed name, or a loopback origin on the hub's port. No
//! answer ever carries a CORS header that would let another origin read it.
//!
//! **Every answer** carries `X-Frame-Options: DENY`, a `Content-Security-Policy` with
//! `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy:
//! no-referrer` and a same-origin resource policy. HTTPS and loopback answers also carry a
//! same-origin opener policy. API answers also carry `Cache-Control: no-store` and a policy
//! that allows nothing; the web app's files bring their own policy (see [`crate::ui`]).
//!
//! **Size.** Requests whose headers, target or declared body are too large are answered with
//! the error envelope before any route runs.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::uri::Authority;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use wrath_protocol::ApiErrorResponse;

use crate::MAX_REQUEST_BODY_BYTES;

/// Largest total size of a request's header lines answered normally.
pub const MAX_HEADER_BYTES: usize = 32 * 1024;

/// Longest request target (path and query) answered normally.
pub const MAX_TARGET_BYTES: usize = 8 * 1024;

/// The policy for every answer that is not one of the web app's files: nothing may load,
/// nothing may frame it.
pub const API_CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// What the hub knows about the connection a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// The hub's own address on this connection: the address the client connected to.
    pub local: SocketAddr,
}

/// One entry of `allowed_hosts`: a name, and optionally the only port it is allowed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedHost {
    name: String,
    port: Option<u16>,
}

impl AllowedHost {
    /// Reads one `allowed_hosts` entry: a host name or address, optionally with `:port`.
    pub fn parse(entry: &str) -> Result<Self, String> {
        let trimmed = entry.trim();
        let problem = || {
            format!(
                "\"{entry}\" is not a host name. Write a name such as \"wrath.home.arpa\" or \
                 \"wrath.example.com:443\", without http:// or a path"
            )
        };
        if trimmed.is_empty()
            || trimmed.contains("://")
            || trimmed.contains(['/', '@', '*', '?', '#'])
            || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(problem());
        }
        let (name, port) = split_authority(trimmed).ok_or_else(problem)?;
        let plain_name = name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
        if !plain_name && name.parse::<IpAddr>().is_err() {
            return Err(problem());
        }
        Ok(Self { name, port })
    }

    /// Whether `host` on `port` (as the client wrote it; `None` when no port was written)
    /// is this entry. A port-less name the client wrote matches an entry on port 80 or 443.
    fn matches(&self, host: &str, port: Option<u16>) -> bool {
        if self.name != host {
            return false;
        }
        match (self.port, port) {
            (None, _) => true,
            (Some(wanted), Some(given)) => wanted == given,
            (Some(wanted), None) => wanted == 80 || wanted == 443,
        }
    }
}

/// Which names the hub answers to beyond loopback names and addresses.
#[derive(Debug, Clone, Default)]
pub struct HostPolicy {
    allowed: Arc<Vec<AllowedHost>>,
}

impl HostPolicy {
    /// Answers loopback names and addresses only.
    pub fn loopback_only() -> Self {
        Self::default()
    }

    /// Also answers the names in `allowed_hosts` (each checked with [`AllowedHost::parse`]).
    pub fn with_allowed_hosts<S: AsRef<str>>(allowed_hosts: &[S]) -> Result<Self, String> {
        let allowed = allowed_hosts
            .iter()
            .map(|entry| AllowedHost::parse(entry.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            allowed: Arc::new(allowed),
        })
    }

    fn listed(&self, host: &str, port: Option<u16>) -> bool {
        self.allowed.iter().any(|entry| entry.matches(host, port))
    }

    /// Whether the hub answers a request that names `host` (and `port`, when written).
    pub fn allows_host(&self, host: &str, port: Option<u16>) -> bool {
        is_loopback_name(host) || host.parse::<IpAddr>().is_ok() || self.listed(host, port)
    }

    /// Whether a change carrying `origin` comes from the hub's own pages. `request_host` is
    /// the request's own `Host` (already allowed); `hub_port` is the port the client
    /// connected to, when known.
    pub fn allows_origin(
        &self,
        origin: &str,
        request_host: (&str, Option<u16>),
        hub_port: Option<u16>,
    ) -> bool {
        let Some((scheme, authority)) = origin.split_once("://") else {
            return false;
        };
        let default_port = match scheme.to_ascii_lowercase().as_str() {
            "http" => 80,
            "https" => 443,
            _ => return false,
        };
        let Some((host, port)) = split_authority(authority) else {
            return false;
        };
        let effective = port.unwrap_or(default_port);
        let (request_name, request_port) = request_host;
        let same_origin = host == request_name && request_port.unwrap_or(default_port) == effective;
        let loopback_on_hub_port = is_loopback(&host) && hub_port == Some(effective);
        same_origin || loopback_on_hub_port || self.listed(&host, Some(effective))
    }
}

/// `localhost` and every name under `.localhost`, which browsers keep on this computer.
fn is_loopback_name(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

fn is_loopback(host: &str) -> bool {
    is_loopback_name(host) || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Splits `host[:port]` (IPv6 in brackets) into a normalised host (lowercase, no brackets, no
/// trailing dot) and the port, when one is written. `None` when it is not an authority.
pub fn split_authority(value: &str) -> Option<(String, Option<u16>)> {
    if value.contains('@') {
        return None;
    }
    let authority: Authority = value.parse().ok()?;
    let host = authority.host();
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    // `Authority` accepts `name:` and out-of-range ports quietly; refuse both.
    let writes_a_port = authority.as_str().len() > authority.host().len();
    let port = authority.port_u16();
    if writes_a_port && port.is_none() {
        return None;
    }
    Some((host, port))
}

/// Whether a request path belongs to the API rather than the web app.
fn is_api(path: &str) -> bool {
    path == "/v1" || path.starts_with("/v1/")
}

/// Whether a method only reads.
fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// A name or address shown back in a refusal: printable ASCII, at most 100 characters.
fn shown(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(100)
        .collect()
}

fn envelope(status: StatusCode, code: &str, message: String) -> Response {
    (
        status,
        Json(ApiErrorResponse {
            code: code.to_string(),
            message,
        }),
    )
        .into_response()
}

/// A refusal: the error envelope under `/v1`, the same sentence as plain text elsewhere.
fn refusal(api: bool, status: StatusCode, code: &str, message: String) -> Response {
    if api {
        return envelope(status, code, message);
    }
    let mut response = (status, format!("{message}\n")).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

fn unknown_host(api: bool, name: &str) -> Response {
    let name = shown(name);
    refusal(
        api,
        StatusCode::MISDIRECTED_REQUEST,
        "unknown_host",
        format!(
            "This hub does not answer to the name {name}. If you reach the hub by that name, \
             add \"{name}\" to allowed_hosts under [daemon] in wrath.toml and restart the hub."
        ),
    )
}

fn bad_host(api: bool) -> Response {
    refusal(
        api,
        StatusCode::BAD_REQUEST,
        "bad_host",
        "The request must name the hub in exactly one Host header.".to_string(),
    )
}

/// Require exactly one Host, even for an absolute request target.
fn request_host(headers: &HeaderMap) -> Option<(String, Option<u16>)> {
    let mut hosts = headers.get_all(header::HOST).iter();
    let (Some(raw_host), None) = (hosts.next(), hosts.next()) else {
        return None;
    };
    split_authority(raw_host.to_str().ok()?)
}

/// Checks one request's `Host`, size and `Origin`; `Some` is the refusal to send instead.
fn screen(
    policy: &HostPolicy,
    request: &Request,
    authority: Option<(String, Option<u16>)>,
) -> Option<Response> {
    let api = is_api(request.uri().path());
    let headers = request.headers();
    let Some((host, port)) = authority else {
        return Some(bad_host(api));
    };
    if !policy.allows_host(&host, port) {
        return Some(unknown_host(api, &host));
    }
    if let Some(target) = request.uri().authority() {
        match split_authority(target.as_str()) {
            Some((name, target_port)) if policy.allows_host(&name, target_port) => {}
            Some((name, _)) => return Some(unknown_host(api, &name)),
            None => return Some(bad_host(api)),
        }
    }

    // Size, before any route reads anything.
    if let Some(refused) = oversized(request, api) {
        return Some(refused);
    }

    // A change must come from the hub's own pages.
    if !is_safe(request.method()) {
        let hub_port = request
            .extensions()
            .get::<ConnectionInfo>()
            .map(|info| info.local.port());
        for origin in headers.get_all(header::ORIGIN) {
            let from_hub = origin
                .to_str()
                .is_ok_and(|origin| policy.allows_origin(origin, (&host, port), hub_port));
            if !from_hub {
                return Some(refusal(
                    api,
                    StatusCode::FORBIDDEN,
                    "cross_site",
                    "The hub refuses changes sent by another website. Use the hub's own app, \
                     or add the name you open it by to allowed_hosts under [daemon] in \
                     wrath.toml."
                        .to_string(),
                ));
            }
        }
    }
    None
}

fn oversized(request: &Request, api: bool) -> Option<Response> {
    let header_bytes: usize = request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 4)
        .sum();
    if header_bytes > MAX_HEADER_BYTES {
        return Some(refusal(
            api,
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "headers_too_large",
            format!(
                "The request's headers are too large. The limit is {} KiB.",
                MAX_HEADER_BYTES / 1024
            ),
        ));
    }
    let target_len = request
        .uri()
        .path_and_query()
        .map_or(0, |target| target.as_str().len());
    if target_len > MAX_TARGET_BYTES {
        return Some(refusal(
            api,
            StatusCode::URI_TOO_LONG,
            "uri_too_long",
            format!(
                "The request's address is too long. The limit is {} KiB.",
                MAX_TARGET_BYTES / 1024
            ),
        ));
    }
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    if declared.is_some_and(|len| len > MAX_REQUEST_BODY_BYTES as u64) {
        return Some(refusal(
            api,
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!(
                "The request body is too large. The limit is {} KiB.",
                MAX_REQUEST_BODY_BYTES / 1024
            ),
        ));
    }
    None
}

const OPENER_POLICY: HeaderName = HeaderName::from_static("cross-origin-opener-policy");

/// Sets the default response headers and removes any that would let another origin in.
pub fn harden(headers: &mut HeaderMap, api: bool) {
    let cors: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("access-control-allow-"))
        .cloned()
        .collect();
    for name in cors {
        headers.remove(name);
    }
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(OPENER_POLICY, HeaderValue::from_static("same-origin"));
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    let policy = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    match policy {
        Some(policy) if policy.contains("frame-ancestors 'none'") => {}
        Some(policy) => {
            if let Ok(value) = HeaderValue::from_str(&format!("{policy}; frame-ancestors 'none'")) {
                headers.insert(header::CONTENT_SECURITY_POLICY, value);
            }
        }
        None => {
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(API_CONTENT_SECURITY_POLICY),
            );
        }
    }
    if api && !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

async fn front_door(State(policy): State<HostPolicy>, request: Request, next: Next) -> Response {
    let api = is_api(request.uri().path());
    let authority = request_host(request.headers());
    // Browsers ignore the opener policy and warn on plain HTTP away from loopback.
    // The proxy hint only affects this response header, never access checks.
    let send_opener_policy = request.uri().scheme_str() == Some("https")
        || request
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|proto| proto.as_bytes().eq_ignore_ascii_case(b"https"))
        || authority.as_ref().is_some_and(|(host, _)| is_loopback(host));
    let mut response = match screen(&policy, &request, authority) {
        Some(refused) => {
            let mut refused = refused;
            refused
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            refused
        }
        None => next.run(request).await,
    };
    harden(response.headers_mut(), api);
    if !send_opener_policy {
        response.headers_mut().remove(OPENER_POLICY);
    }
    response
}

/// Puts the front door in front of `router`: the outermost layer, so nothing else runs for a
/// request it refuses.
pub fn protect(router: Router, policy: HostPolicy) -> Router {
    router.layer(axum::middleware::from_fn_with_state(policy, front_door))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_host_entries_are_names_or_addresses_with_an_optional_port() {
        let entry = AllowedHost::parse("Wrath.Home.Arpa.").expect("name");
        assert!(entry.matches("wrath.home.arpa", Some(8787)));
        assert!(entry.matches("wrath.home.arpa", None));
        let with_port = AllowedHost::parse("hub.example.com:443").expect("name and port");
        assert!(with_port.matches("hub.example.com", Some(443)));
        assert!(with_port.matches("hub.example.com", None));
        assert!(!with_port.matches("hub.example.com", Some(8787)));
        assert!(AllowedHost::parse("[fd00::5]:8787").is_ok());
        for bad in [
            "",
            "http://hub.example.com",
            "hub.example.com/",
            "*.example.com",
            "user@hub",
            "two words",
            "hub..example",
            "hub:",
            "hub:99999",
        ] {
            assert!(AllowedHost::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hosts_the_hub_answers_to() {
        let policy = HostPolicy::with_allowed_hosts(&["wrath.home.arpa"]).expect("policy");
        for (host, port) in [
            ("localhost", None),
            ("app.localhost", Some(8787)),
            ("127.0.0.1", Some(8787)),
            ("::1", Some(1)),
            ("192.168.1.20", Some(8787)),
            ("wrath.home.arpa", Some(8787)),
        ] {
            assert!(policy.allows_host(host, port), "{host}");
        }
        for host in [
            "evil.example",
            "localhost.evil.example",
            "wrath.home.arpa.evil",
            "127.0.0.1.nip.io",
        ] {
            assert!(!policy.allows_host(host, Some(8787)), "{host}");
        }
    }

    #[test]
    fn origins_the_hub_accepts_changes_from() {
        let policy = HostPolicy::with_allowed_hosts(&["hub.example.com"]).expect("policy");
        let local = ("localhost", Some(8787));
        assert!(policy.allows_origin("http://localhost:8787", local, Some(8787)));
        assert!(policy.allows_origin("http://127.0.0.1:8787", local, Some(8787)));
        assert!(policy.allows_origin(
            "https://hub.example.com",
            ("127.0.0.1", Some(8787)),
            Some(8787)
        ));
        assert!(policy.allows_origin(
            "http://192.168.1.20:8787",
            ("192.168.1.20", Some(8787)),
            Some(8787)
        ));
        for origin in [
            "https://evil.example",
            "null",
            "http://203.0.113.9",
            "http://localhost:3000",
            "file://",
            "ftp://localhost:8787",
            "http://192.168.1.20:8787",
        ] {
            assert!(!policy.allows_origin(origin, local, Some(8787)), "{origin}");
        }
    }

    #[tokio::test]
    async fn opener_policy_is_limited_to_loopback_and_https() {
        use axum::body::Body;
        use tower::ServiceExt;

        let policy = HostPolicy::with_allowed_hosts(&["hub.home.arpa"]).unwrap();
        let router = protect(Router::new().route("/", axum::routing::get(|| async {})), policy);
        for (uri, host, forwarded, expected) in [
            ("/", "localhost:8787", None, true),
            ("/", "App.Localhost.", None, true),
            ("/", "127.0.0.1:8787", None, true),
            ("/", "[::1]:8787", None, true),
            ("/", "192.168.1.20:8787", None, false),
            ("/", "hub.home.arpa", Some("http"), false),
            ("https://hub.home.arpa/", "hub.home.arpa", None, true),
            ("/", "hub.home.arpa", Some("https"), true),
        ] {
            let mut request = axum::http::Request::builder().uri(uri).header(header::HOST, host);
            if let Some(proto) = forwarded {
                request = request.header("x-forwarded-proto", proto);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let headers = response.headers();
            assert_eq!(
                headers.get("cross-origin-opener-policy").map(|v| v.to_str().unwrap()),
                expected.then_some("same-origin"),
                "{uri} {host} {forwarded:?}"
            );
            assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
            assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        }
    }

    #[test]
    fn hardening_keeps_a_page_policy_and_drops_cors() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        harden(&mut headers, false);
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "default-src 'self'; frame-ancestors 'none'"
        );
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert!(!headers.contains_key(header::CACHE_CONTROL));
    }
}
