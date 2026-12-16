//! DNS resolution, IP pinning, SSRF/RFC1918/link-local/embedded-IPv4-IPv6 blocking,
//! and CIDR enforcement.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use async_trait::async_trait;
use ipnet::IpNet;
use parking_lot::RwLock;
use url::Url;
use wrath_core::{adapter::ValidatedManifest, EgressRule, SandboxCapability};

use crate::error::VaultError;
use crate::secret::host_matches_pattern;

/// Pluggable async DNS resolver so production code uses system DNS while tests
/// can deterministically simulate DNS rebinding or route allowlisted names locally.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, VaultError>;
}

/// An immutable borrow keeps the exact URL (including its port) bound to
/// the socket for one request. A redirect must acquire a fresh target.
pub(crate) struct VerifiedTarget<'a> {
    url: &'a Url,
    host: &'a str,
    addr: SocketAddr,
}

impl<'a> VerifiedTarget<'a> {
    pub(crate) async fn resolve(
        url: &'a Url,
        manifest: &ValidatedManifest,
        resolver: &dyn DnsResolver,
    ) -> Result<Self, VaultError> {
        let host = http_host(url)?;
        if !manifest_allows_host(&manifest.sandbox, host) {
            return Err(VaultError::ManifestHostDenied { host: host.into() });
        }
        let port = url.port_or_known_default().ok_or_else(|| VaultError::InvalidUrl {
            url: url.to_string(),
            reason: "missing port for scheme".into(),
        })?;
        let addrs = resolver.resolve(host, port).await?;
        let Some(&addr) = addrs.first() else {
            return Err(VaultError::DnsResolutionFailed {
                host: host.into(),
                reason: "DNS returned no addresses".into(),
            });
        };
        for candidate in addrs {
            if candidate.port() != port {
                return Err(VaultError::DnsResolutionFailed {
                    host: host.into(),
                    reason: "resolver returned a different port".into(),
                });
            }
            validate_resolved_ip(&manifest.sandbox, host, candidate.ip())?;
        }
        Ok(Self { url, host, addr })
    }

    pub(crate) fn url(&self) -> &Url {
        self.url
    }

    pub(crate) fn host(&self) -> &str {
        self.host
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }
}

/// The initial URL and every redirect have the same authority restrictions.
pub(crate) fn http_host(url: &Url) -> Result<&str, VaultError> {
    let invalid = |reason: &str| VaultError::InvalidUrl {
        url: url.to_string(),
        reason: reason.into(),
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid("only http/https permitted"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("embedded URL credentials are forbidden; use secret:// headers"));
    }
    url.host_str()
        .map(|host| host.trim_matches(['[', ']']))
        .ok_or_else(|| invalid("URL is missing a host"))
}

/// Production DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Debug, Default)]
pub struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, VaultError> {
        if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| VaultError::DnsResolutionFailed {
                host: host.to_string(),
                reason: e.to_string(),
            })?
            .collect();

        if addrs.is_empty() {
            return Err(VaultError::DnsResolutionFailed {
                host: host.to_string(),
                reason: "DNS returned no addresses".to_string(),
            });
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory DNS resolver for testing DNS-rebinding defenses and local mock servers.
#[derive(Debug, Default)]
pub struct StaticDnsResolver {
    records: RwLock<HashMap<String, Vec<IpAddr>>>,
}

impl StaticDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, host: impl Into<String>, ips: Vec<IpAddr>) {
        self.records
            .write()
            .insert(host.into().to_ascii_lowercase(), ips);
    }
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, VaultError> {
        let trimmed = host.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let key = trimmed.to_ascii_lowercase();
        let guard = self.records.read();
        let Some(ips) = guard.get(&key) else {
            return Err(VaultError::DnsResolutionFailed {
                host: host.to_string(),
                reason: "no static DNS record configured".to_string(),
            });
        };
        if ips.is_empty() {
            return Err(VaultError::DnsResolutionFailed {
                host: host.to_string(),
                reason: "empty static DNS record".to_string(),
            });
        }
        Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
    }
}

/// Extracts an embedded IPv4 address from known IPv6 transition/tunneling mechanisms:
/// - IPv4-mapped (`::ffff:0:0/96`)
/// - IPv4-compatible (`::/96`, excluding `::` and `::1`)
/// - NAT64 Well-Known Prefix (`64:ff9b::/96`)
/// - NAT64 Local-Use Prefix (`64:ff9b:1::/48`, RFC 8215 : low 32 bits)
/// - 6to4 (`2002::/16`, RFC 3056 : bits 16..48)
/// - Teredo (`2001::/32`, RFC 4380 : obfuscated low 32 bits XOR `0xffff_ffff`)
pub fn extract_embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }

    let segs = ip.segments();

    // IPv4-compatible ::/96 (deprecated RFC 4291; skip :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }

    // NAT64 Well-Known Prefix 64:ff9b::/96 (RFC 6052)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }

    // NAT64 Local-Use Prefix 64:ff9b:1::/48 (RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ));
    }

    // 6to4 2002::/16 (RFC 3056): embedded IPv4 is in segs[1..3]
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        ));
    }

    // Teredo 2001:0000::/32 (RFC 4380): client IPv4 is bitwise inverted in segs[6..8]
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let hi = !segs[6];
        let lo = !segs[7];
        return Some(Ipv4Addr::new(
            (hi >> 8) as u8,
            (hi & 0xff) as u8,
            (lo >> 8) as u8,
            (lo & 0xff) as u8,
        ));
    }

    None
}

/// Returns `true` if `ip` belongs to a non-global, loopback, RFC1918, link-local,
/// cloud metadata, unique-local, multicast, embedded-IPv4 transition, or reserved range.
pub fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_ipv4(v4),
        IpAddr::V6(v6) => is_restricted_ipv6(v6),
    }
}

fn is_restricted_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 0.0.0.0/8 ("this" network / unspecified)
    if octets[0] == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918)
    if octets[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 Shared Address Space / CGNAT)
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return true;
    }
    // 127.0.0.0/8 (Loopback)
    if octets[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (Link-local & cloud metadata 169.254.169.254)
    if octets[0] == 169 && octets[1] == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918)
    if octets[0] == 172 && (16..=31).contains(&octets[1]) {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if octets[0] == 192 && octets[1] == 0 && (octets[2] == 0 || octets[2] == 2) {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918)
    if octets[0] == 192 && octets[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 (Benchmarking)
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if octets[0] == 198 && octets[1] == 51 && octets[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if octets[0] == 203 && octets[1] == 0 && octets[2] == 113 {
        return true;
    }
    // 224.0.0.0/4 (Multicast) and 240.0.0.0/4 (Reserved + Broadcast 255.255.255.255)
    if octets[0] >= 224 {
        return true;
    }
    false
}

fn is_restricted_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();

    // Check any embedded IPv4 transition prefix first (IPv4-mapped, IPv4-compat, NAT64, 6to4, Teredo).
    if let Some(embedded_v4) = extract_embedded_ipv4(ip) {
        if is_restricted_ipv4(embedded_v4) {
            return true;
        }
        // Fail closed on ALL IPv6-to-IPv4 transition/tunneling prefixes (NAT64, 6to4, Teredo, compat, mapped)
        // because routers/gateways can translate them to internal IPv4 networks.
        return true;
    }

    // Default-deny anything outside global unicast `2000::/3`.
    // This covers ::, ::1, ::/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, fc00::/7, fe80::/10, fec0::/10, ff00::/8.
    if (segs[0] & 0xe000) != 0x2000 {
        return true;
    }

    // Special-purpose allocations inside 2000::/3:
    // - 2001:0000::/32 (Teredo)
    // - 2001:0002::/48 (Benchmarking RFC 5180)
    // - 2001:0010::/28 and 2001:0020::/28 (ORCHID / ORCHIDv2)
    // - 2001:0db8::/32 (Documentation RFC 3849)
    // - 2002::/16 (6to4)
    if segs[0] == 0x2002 {
        return true;
    }
    if segs[0] == 0x2001
        && (segs[1] == 0x0000
            || segs[1] == 0x0db8
            || (segs[1] == 0x0002 && segs[2] == 0x0000)
            || (segs[1] & 0xfff0) == 0x0010
            || (segs[1] & 0xfff0) == 0x0020)
    {
        return true;
    }

    false
}

/// Checks whether a destination `host` is allowed by the manifest's `EgressRule`s
/// before DNS resolution.
pub fn manifest_allows_host(caps: &[SandboxCapability], host: &str) -> bool {
    let trimmed = host.trim_matches(|c| c == '[' || c == ']');
    let parsed_ip = trimmed.parse::<IpAddr>().ok();

    for cap in caps {
        if let SandboxCapability::Egress(rule) = cap {
            match rule {
                EgressRule::None => {}
                EgressRule::HostPattern { hosts } => {
                    if hosts.iter().any(|p| host_matches_pattern(p, trimmed)) {
                        return true;
                    }
                }
                EgressRule::LocalOnly { cidrs } => {
                    if let Some(ip) = parsed_ip {
                        if ip_in_cidrs(ip, cidrs) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Validates a resolved `IpAddr` against SSRF rules AND the manifest's `EgressRule`s.
pub fn validate_resolved_ip(
    caps: &[SandboxCapability],
    host: &str,
    ip: IpAddr,
) -> Result<(), VaultError> {
    let local_cidrs_allow = caps.iter().any(|cap| match cap {
        SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }) => ip_in_cidrs(ip, cidrs),
        _ => false,
    });

    if is_restricted_ip(ip) {
        if local_cidrs_allow {
            return Ok(());
        }
        return Err(VaultError::SsrfBlocked {
            host: host.to_string(),
            ip: ip.to_string(),
        });
    }

    let trimmed = host.trim_matches(|c| c == '[' || c == ']');
    let host_pattern_allows = caps.iter().any(|cap| match cap {
        SandboxCapability::Egress(EgressRule::HostPattern { hosts }) => {
            hosts.iter().any(|p| host_matches_pattern(p, trimmed))
        }
        _ => false,
    });

    if host_pattern_allows {
        Ok(())
    } else {
        Err(VaultError::ManifestHostDenied {
            host: host.to_string(),
        })
    }
}

/// Checks if `ip` matches any valid CIDR string in `cidrs` (also handles IPv4-mapped IPv6).
pub fn ip_in_cidrs(ip: IpAddr, cidrs: &[String]) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        other => other,
    };

    cidrs.iter().any(|raw| {
        if let Ok(net) = raw.parse::<IpNet>() {
            net.contains(&normalized)
        } else if let Ok(exact) = raw.parse::<IpAddr>() {
            exact == normalized
        } else {
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Answers(Vec<SocketAddr>);

    #[async_trait]
    impl DnsResolver for Answers {
        async fn resolve(&self, _: &str, _: u16) -> Result<Vec<SocketAddr>, VaultError> {
            Ok(self.0.clone())
        }
    }

    #[tokio::test]
    async fn only_a_complete_allowed_answer_can_pin_a_target() {
        let manifest = serde_json::from_value::<wrath_core::AdapterManifest>(serde_json::json!({
            "name":"adapter", "version":"1", "principal":"/adapters/example", "owned_prefix":"/example",
            "sandbox":[SandboxCapability::Egress(EgressRule::HostPattern { hosts: vec!["example.org".into()] })]
        })).unwrap().validate_into().unwrap();
        let url = Url::parse("https://example.org/path").unwrap();
        let good = "8.8.8.8:443".parse().unwrap();
        let pin = VerifiedTarget::resolve(&url, &manifest, &Answers(vec![good])).await.unwrap();
        assert_eq!(pin.addr(), good);
        assert_eq!(pin.url(), &url);
        for addrs in [
            vec![],
            vec![good, "127.0.0.1:443".parse().unwrap()],
            vec!["8.8.8.8:80".parse().unwrap()],
        ] {
            assert!(VerifiedTarget::resolve(&url, &manifest, &Answers(addrs)).await.is_err());
        }
        for raw in ["ftp://example.org", "https://user@example.org", "https://other.example.org"] {
            let next = url.join(raw).unwrap();
            assert!(VerifiedTarget::resolve(&next, &manifest, &Answers(vec![good])).await.is_err());
        }
    }
}
