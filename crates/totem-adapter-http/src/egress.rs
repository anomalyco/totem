//! Clean-room SSRF & egress firewall enforcement for `totem-adapter-http`.
//!
//! Validates every outbound HTTP poll URL against the adapter's declared
//! [`totem_adapter_sdk::totem_core::EgressRule`] BEFORE connecting:
//! - Allows only `http://` and `https://` schemes.
//! - Resolves hostnames and validates EVERY resolved IP address (including IPv4-mapped IPv6).
//! - Under `EgressRule::HostPattern`, strictly blocks all private, loopback, link-local,
//!   RFC 1918, ULA, unspecified, and cloud metadata IPs (preventing SSRF / DNS rebinding).
//! - Under `EgressRule::LocalOnly`, strictly permits only IPs contained within the declared
//!   local CIDRs.
//! - Under `EgressRule::None`, rejects all outbound HTTP requests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;
use totem_adapter_sdk::totem_core::EgressRule;

/// Errors returned when an outbound URL violates the adapter's egress policy.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EgressError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("unsupported URL scheme '{0}': only http and https are allowed")]
    UnsupportedScheme(String),
    #[error("URL has no host")]
    MissingHost,
    #[error("egress denied by manifest policy: {0}")]
    Denied(String),
    #[error("DNS resolution failed for host '{host}': {reason}")]
    DnsFailed { host: String, reason: String },
}

/// Validated target endpoint with pinned resolved socket addresses.
#[derive(Debug, Clone)]
pub struct ValidatedEndpoint {
    pub url: reqwest::Url,
    pub host: String,
    pub addrs: Vec<SocketAddr>,
}

/// Parses `raw_url`, resolves its host, and validates both host and every resolved IP
/// against `egress_rule`.
pub async fn validate_outbound_url(
    raw_url: &str,
    egress_rule: &EgressRule,
) -> Result<ValidatedEndpoint, EgressError> {
    let url = reqwest::Url::parse(raw_url).map_err(|e| EgressError::InvalidUrl(e.to_string()))?;
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(EgressError::UnsupportedScheme(other.to_string())),
    }

    let host = url
        .host_str()
        .ok_or(EgressError::MissingHost)?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| EgressError::InvalidUrl("missing port".to_string()))?;

    match egress_rule {
        EgressRule::None => Err(EgressError::Denied(
            "manifest declares EgressRule::None".to_string(),
        )),
        EgressRule::LocalOnly { cidrs } => {
            let addrs = resolve_host_addrs(&host, port).await?;
            for addr in &addrs {
                let ip = canonical_ip(addr.ip());
                let allowed = cidrs.iter().any(|cidr| ip_in_cidr(ip, cidr));
                if !allowed {
                    return Err(EgressError::Denied(format!(
                        "resolved IP {ip} is outside allowed LocalOnly CIDRs"
                    )));
                }
            }
            Ok(ValidatedEndpoint { url, host, addrs })
        }
        EgressRule::HostPattern { hosts } => {
            if !hosts.iter().any(|pat| host_pattern_matches(pat, &host)) {
                return Err(EgressError::Denied(format!(
                    "host '{host}' does not match manifest HostPattern allowlist"
                )));
            }
            let addrs = resolve_host_addrs(&host, port).await?;
            for addr in &addrs {
                let ip = canonical_ip(addr.ip());
                if is_non_public_ip(ip) {
                    return Err(EgressError::Denied(format!(
                        "SSRF blocked: host '{host}' resolved to non-public IP {ip}"
                    )));
                }
            }
            Ok(ValidatedEndpoint { url, host, addrs })
        }
    }
}

async fn resolve_host_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, EgressError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| EgressError::DnsFailed {
            host: host.to_string(),
            reason: e.to_string(),
        })?
        .collect();
    if resolved.is_empty() {
        return Err(EgressError::DnsFailed {
            host: host.to_string(),
            reason: "no addresses returned".to_string(),
        });
    }
    Ok(resolved)
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into their canonical `IpAddr::V4`.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Returns `true` if `ip` is loopback, RFC 1918 private, link-local / cloud metadata,
/// CGNAT (`100.64.0.0/10`), ULA, multicast, broadcast, documentation, or unspecified.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || v4.is_unspecified()
                // 0.0.0.0/8 ("this network")
                || octets[0] == 0
                // 100.64.0.0/10 (Carrier-grade NAT / shared address space)
                || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
                // 192.0.0.0/24 (IETF protocol assignments)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                // 198.18.0.0/15 (benchmarking)
                || (octets[0] == 198 && (octets[1] & 0xFE) == 18)
                // 240.0.0.0/4 (reserved)
                || octets[0] >= 240
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fc00::/7 (Unique Local Address)
                || (seg0 & 0xFE00) == 0xFC00
                // fe80::/10 (Link-local unicast)
                || (seg0 & 0xFFC0) == 0xFE80
                // 2001:db8::/32 (Documentation)
                || (seg0 == 0x2001 && v6.segments()[1] == 0x0DB8)
        }
    }
}

/// Checks whether `ip` falls inside a CIDR block such as `"127.0.0.1/32"` or `"192.168.0.0/16"`.
pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };

    match (canonical_ip(ip), canonical_ip(net_ip)) {
        (IpAddr::V4(addr), IpAddr::V4(net)) if prefix <= 32 => ipv4_in_cidr(addr, net, prefix),
        (IpAddr::V6(addr), IpAddr::V6(net)) if prefix <= 128 => ipv6_in_cidr(addr, net, prefix),
        _ => false,
    }
}

fn ipv4_in_cidr(addr: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    (u32::from(addr) & mask) == (u32::from(net) & mask)
}

fn ipv6_in_cidr(addr: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    (u128::from(addr) & mask) == (u128::from(net) & mask)
}

fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    if pat == "*" || pat == h {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        return h == suffix || h.ends_with(&format!(".{suffix}"));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_ssrf_to_loopback_rfc1918_and_metadata_under_host_pattern() {
        let internet_egress = EgressRule::HostPattern {
            hosts: vec!["*".to_string()],
        };
        assert!(validate_outbound_url("http://127.0.0.1:8080/secret", &internet_egress)
            .await
            .is_err());
        assert!(validate_outbound_url("http://169.254.169.254/latest/meta-data", &internet_egress)
            .await
            .is_err());
        assert!(validate_outbound_url("http://10.0.0.1/admin", &internet_egress)
            .await
            .is_err());
        assert!(validate_outbound_url("http://[::ffff:127.0.0.1]/admin", &internet_egress)
            .await
            .is_err());
        assert!(validate_outbound_url("file:///etc/passwd", &internet_egress)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn allows_explicit_local_cidr_only_under_local_only() {
        let loopback_only = EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        };
        assert!(validate_outbound_url("http://127.0.0.1:8080/ok", &loopback_only)
            .await
            .is_ok());
        assert!(validate_outbound_url("http://169.254.169.254/latest/meta-data", &loopback_only)
            .await
            .is_err());
        assert!(validate_outbound_url("http://192.168.1.10/api", &loopback_only)
            .await
            .is_err());
    }
}
