//! Parses a Hue bridge base URL into the one transport the adapter is allowed to use.
//!
//! The application key travels on every request, so the transport decides who can read it.
//! The rules, checked once when the adapter is built:
//!
//! - `https` to a LAN bridge must pin the bridge's certificate
//!   ([`HueAdapterConfig::with_pinned_ca_pem`](crate::HueAdapterConfig::with_pinned_ca_pem)).
//!   A Hue bridge's certificate is issued by Signify's private bridge CA, which no public trust
//!   store contains, so without a pin the connection can only fail; the adapter says so at
//!   build time instead of retrying a handshake that cannot succeed.
//! - `https` to the local machine without a pin is verified against the system roots. TLS
//!   verification is never turned off.
//! - `http` to the local machine is allowed for in-process test bridges: the key never leaves
//!   the host.
//! - `http` to a LAN host sends the key in the clear and needs the explicit
//!   [`HueAdapterConfig::with_allow_insecure_http`](crate::HueAdapterConfig::with_allow_insecure_http)
//!   opt-in.
//! - The URL must be a bare `scheme://host[:port]`: userinfo, a query, a fragment or a path
//!   would steer requests somewhere other than the bridge.

use totem_adapter_sdk::{SdkError, SdkResult};
use url::Url;

use crate::pairing::is_loopback_host;

/// How the adapter reaches the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeTransport {
    /// `https`, trusting only the pinned bridge certificate.
    PinnedTls,
    /// `https` to the local machine, verified against the system roots.
    LoopbackTls,
    /// `http` to the local machine (an in-process test bridge).
    LoopbackCleartext,
    /// `http` to a LAN host, explicitly opted into.
    InsecureCleartext,
}

impl BridgeTransport {
    /// Whether the application key crosses the network encrypted.
    pub fn is_encrypted(self) -> bool {
        matches!(self, Self::PinnedTls | Self::LoopbackTls)
    }
}

/// Parses `base_url` and picks its transport, refusing every combination that could hand the
/// application key to someone other than the bridge.
pub fn parse_bridge_transport(
    base_url: &str,
    pinned: bool,
    allow_insecure_http: bool,
) -> SdkResult<BridgeTransport> {
    if base_url.chars().any(char::is_whitespace) {
        return Err(SdkError::InvalidUrl(
            "hue bridge base_url must not contain whitespace".to_string(),
        ));
    }
    let parsed = Url::parse(base_url).map_err(|e| {
        SdkError::InvalidUrl(format!("hue bridge base_url is not a valid URL: {e}"))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SdkError::InvalidUrl(
            "hue bridge base_url must not embed userinfo credentials".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SdkError::InvalidUrl(
            "hue bridge base_url must not carry a query string or fragment".to_string(),
        ));
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(SdkError::InvalidUrl(
            "hue bridge base_url must not contain a path; pass only scheme://host[:port]"
                .to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| SdkError::InvalidUrl("hue bridge base_url is missing a host".to_string()))?;
    let loopback = is_loopback_host(host);
    match (parsed.scheme(), pinned, loopback) {
        ("https", true, _) => Ok(BridgeTransport::PinnedTls),
        ("https", false, true) => Ok(BridgeTransport::LoopbackTls),
        ("https", false, false) => Err(SdkError::Tls(format!(
            "the Hue bridge at '{host}' needs its certificate pinned (hue.pinned_ca_pem_path): \
             a bridge certificate is issued by the Hue bridge CA, which no public trust store \
             holds, and the application key is never sent to an unverified peer"
        ))),
        ("http", true, _) => Err(SdkError::Tls(
            "a pinned bridge certificate needs an https:// base_url".to_string(),
        )),
        ("http", false, true) => Ok(BridgeTransport::LoopbackCleartext),
        ("http", false, false) if allow_insecure_http => Ok(BridgeTransport::InsecureCleartext),
        ("http", false, false) => Err(SdkError::InvalidUrl(format!(
            "the Hue bridge at '{host}' must use https; cleartext http would send the \
             application key unencrypted (opt in with with_allow_insecure_http(true))"
        ))),
        (other, _, _) => Err(SdkError::InvalidUrl(format!(
            "hue bridge base_url scheme '{other}' is not supported; use https"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_bridges_must_pin_and_loopback_test_servers_may_not() {
        assert_eq!(
            parse_bridge_transport("https://192.168.1.11", true, false).unwrap(),
            BridgeTransport::PinnedTls
        );
        assert!(matches!(
            parse_bridge_transport("https://192.168.1.11", false, false),
            Err(SdkError::Tls(_))
        ));
        // Even the cleartext opt-in never relaxes https verification.
        assert!(matches!(
            parse_bridge_transport("https://192.168.1.11", false, true),
            Err(SdkError::Tls(_))
        ));
        assert_eq!(
            parse_bridge_transport("https://127.0.0.1:8443", false, false).unwrap(),
            BridgeTransport::LoopbackTls
        );
        assert_eq!(
            parse_bridge_transport("http://127.0.0.1:8080", false, false).unwrap(),
            BridgeTransport::LoopbackCleartext
        );
        assert_eq!(
            parse_bridge_transport("http://[::1]:8080", false, false).unwrap(),
            BridgeTransport::LoopbackCleartext
        );
    }

    #[test]
    fn cleartext_to_the_lan_needs_the_explicit_opt_in() {
        assert!(matches!(
            parse_bridge_transport("http://192.168.1.11", false, false),
            Err(SdkError::InvalidUrl(_))
        ));
        assert_eq!(
            parse_bridge_transport("http://192.168.1.11", false, true).unwrap(),
            BridgeTransport::InsecureCleartext
        );
        assert!(!BridgeTransport::InsecureCleartext.is_encrypted());
        assert!(BridgeTransport::PinnedTls.is_encrypted());
        assert!(matches!(
            parse_bridge_transport("http://192.168.1.11", true, true),
            Err(SdkError::Tls(_))
        ));
    }

    #[test]
    fn smuggled_urls_are_refused() {
        for hostile in [
            "https://user:pass@192.168.1.11",
            "https://192.168.1.11/api",
            "https://192.168.1.11?x=1",
            "https://192.168.1.11#frag",
            "ftp://192.168.1.11",
            "https://192.168.1.11 /x",
            "not a url",
        ] {
            assert!(
                parse_bridge_transport(hostile, true, true).is_err(),
                "{hostile} must be refused"
            );
        }
    }
}
