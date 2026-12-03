//! Pure LAN-only host and port policy.
//!
//! This adapter talks to an NVR or a camera on the operator's own network and must never reach
//! the public internet, a cloud-metadata address or a service it was not configured for. Two
//! checks enforce that, and both are pure:
//!
//! - [`classify_host`] accepts a private, loopback or link-local IPv4 literal, a loopback,
//!   unique-local or link-local IPv6 literal, or a `*.local` name (RFC 6762). Everything else —
//!   a public literal, a bare DNS name that could resolve anywhere, a `host:port` pair, a URL, a
//!   path, a userinfo prefix or any control byte — is refused before a socket exists.
//! - [`validate_port`] rejects port `0`.
//!
//! Resolution is an effect, so it is not done here: the shell resolves a `.local` name and then
//! requires every resolved address to fall inside the adapter's declared egress CIDRs (see
//! `crate::transport`). Doing the literal check purely and the resolved check in the shell is
//! what stops a DNS answer from redirecting the adapter after configuration time.
//!
//! # Sources
//!
//! - RFC 1918 (private IPv4 ranges): <https://www.rfc-editor.org/rfc/rfc1918>
//! - RFC 6761 §6.3 (loopback and the `.local` namespace):
//!   <https://www.rfc-editor.org/rfc/rfc6761>
//! - RFC 3927 (IPv4 link-local `169.254.0.0/16`):
//!   <https://www.rfc-editor.org/rfc/rfc3927>
//! - RFC 4193 (IPv6 unique local addresses): <https://www.rfc-editor.org/rfc/rfc4193>
//! - RFC 4291 (IPv6 addressing, including `fe80::/10` link-local):
//!   <https://www.rfc-editor.org/rfc/rfc4291>

use std::fmt;

/// Longest host string accepted, in bytes (RFC 1035 name length).
pub const MAX_HOST_BYTES: usize = 253;

/// Longest single DNS label accepted, in bytes.
pub const MAX_LABEL_BYTES: usize = 63;

/// Suffix a resolvable name must carry to count as link-local.
pub const LOCAL_NAME_SUFFIX: &str = ".local";

/// How a configured host was classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// A private, loopback or link-local IPv4 literal.
    Ipv4Lan,
    /// A loopback, unique-local or link-local IPv6 literal.
    Ipv6Lan,
    /// A `*.local` name the shell still has to resolve and re-check.
    LocalName,
}

/// Everything that can go wrong validating a configured endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPolicyError {
    /// The host string was empty.
    EmptyHost,
    /// The host string exceeded [`MAX_HOST_BYTES`].
    HostTooLong,
    /// The host string carried a byte that is not part of a hostname or an address literal.
    ForbiddenByte {
        /// The offending byte.
        byte: u8,
    },
    /// The host was an address literal outside every local range.
    PublicAddress,
    /// The host was a DNS name that is not in the `.local` namespace.
    NotALocalName,
    /// Port `0` is not a device port.
    InvalidPort,
}

impl fmt::Display for NetPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyHost => formatter.write_str("host must not be empty"),
            Self::HostTooLong => write!(formatter, "host exceeds {MAX_HOST_BYTES} bytes"),
            Self::ForbiddenByte { byte } => {
                write!(formatter, "host contains the forbidden byte 0x{byte:02x}")
            }
            Self::PublicAddress => {
                formatter.write_str("host is not a private, loopback or link-local address")
            }
            Self::NotALocalName => {
                formatter.write_str("a resolvable host name must end in '.local'")
            }
            Self::InvalidPort => formatter.write_str("port must not be 0"),
        }
    }
}

impl std::error::Error for NetPolicyError {}

/// Parses a canonical dotted-quad IPv4 literal.
///
/// Returns `None` for anything that is not exactly four decimal octets in `0..=255` with no
/// leading zeros, so `010.1.1.1` and `1.2.3` are names rather than addresses.
#[must_use]
pub fn parse_ipv4_octets(raw: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in raw.split('.') {
        if count == 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let value = part.parse::<u16>().ok().filter(|value| *value <= 255)?;
        let slot = octets.get_mut(count)?;
        *slot = value as u8;
        count = count.saturating_add(1);
    }
    if count == 4 {
        Some(octets)
    } else {
        None
    }
}

/// Returns `true` for an IPv4 address inside a private, loopback or link-local range.
///
/// Everything else — including the unspecified address, the limited-broadcast address, shared
/// address space and every globally routable address — is treated as not local.
#[must_use]
pub fn is_lan_ipv4_octets(octets: [u8; 4]) -> bool {
    let [first, second, ..] = octets;
    let loopback = first == 127;
    let rfc1918 =
        first == 10 || (first == 172 && (16..=31).contains(&second)) || (first == 192 && second == 168);
    let link_local = first == 169 && second == 254;
    loopback || rfc1918 || link_local
}

/// Returns `true` for an IPv6 literal that is loopback, unique-local or link-local.
///
/// Only the textual forms this adapter needs are recognised: `::1`, `fc00::/7` and
/// `fe80::/10`. Anything else — including an IPv4-mapped public address — is refused, so an
/// address literal can never be a way out of the LAN.
#[must_use]
pub fn is_lan_ipv6(host: &str) -> bool {
    if !host
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() || byte == b':' || byte == b'.')
    {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "::1" {
        return true;
    }
    // An IPv4-mapped or embedded dotted quad is judged by the IPv4 rule.
    if let Some((_, tail)) = lower.rsplit_once(':') {
        if let Some(octets) = parse_ipv4_octets(tail) {
            return is_lan_ipv4_octets(octets);
        }
    }
    let Some(first) = lower.split(':').next() else {
        return false;
    };
    if first.len() != 4 {
        return false;
    }
    first.starts_with("fe8")
        || first.starts_with("fe9")
        || first.starts_with("fea")
        || first.starts_with("feb")
        || first.starts_with("fc")
        || first.starts_with("fd")
}

/// Returns `true` for a safe DNS label: 1 to [`MAX_LABEL_BYTES`] bytes of `[A-Za-z0-9-]`,
/// never starting or ending with a dash.
#[must_use]
pub fn is_safe_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Classifies and validates a configured host.
///
/// # Errors
///
/// [`NetPolicyError::EmptyHost`], [`NetPolicyError::HostTooLong`],
/// [`NetPolicyError::ForbiddenByte`], [`NetPolicyError::PublicAddress`] or
/// [`NetPolicyError::NotALocalName`].
pub fn classify_host(raw: &str) -> Result<HostKind, NetPolicyError> {
    if raw.is_empty() {
        return Err(NetPolicyError::EmptyHost);
    }
    if raw.len() > MAX_HOST_BYTES {
        return Err(NetPolicyError::HostTooLong);
    }
    for byte in raw.bytes() {
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':')) {
            return Err(NetPolicyError::ForbiddenByte { byte });
        }
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(NetPolicyError::ForbiddenByte { byte: b'.' });
    }

    if let Some(octets) = parse_ipv4_octets(raw) {
        return if is_lan_ipv4_octets(octets) {
            Ok(HostKind::Ipv4Lan)
        } else {
            Err(NetPolicyError::PublicAddress)
        };
    }
    if raw.contains(':') {
        // An IPv6 literal needs at least two colons; a single colon is a `host:port` pair, which
        // is refused outright rather than mistaken for an address.
        if raw.bytes().filter(|byte| *byte == b':').count() < 2 {
            return Err(NetPolicyError::ForbiddenByte { byte: b':' });
        }
        return if is_lan_ipv6(raw) {
            Ok(HostKind::Ipv6Lan)
        } else {
            Err(NetPolicyError::PublicAddress)
        };
    }

    let lower = raw.to_ascii_lowercase();
    if !lower.ends_with(LOCAL_NAME_SUFFIX) {
        return Err(NetPolicyError::NotALocalName);
    }
    let mut labels = 0usize;
    for label in lower.split('.') {
        if !is_safe_dns_label(label) {
            return Err(NetPolicyError::ForbiddenByte { byte: b'.' });
        }
        labels = labels.saturating_add(1);
    }
    if labels < 2 {
        return Err(NetPolicyError::NotALocalName);
    }
    Ok(HostKind::LocalName)
}

/// Returns `true` when `host` may be dialled as a local device.
///
/// The convenience form of [`classify_host`] for call sites that only need the verdict.
#[must_use]
pub fn is_local_host(host: &str) -> bool {
    classify_host(host).is_ok()
}

/// Validates a device port.
///
/// # Errors
///
/// [`NetPolicyError::InvalidPort`] for port `0`.
pub fn validate_port(port: u16) -> Result<(), NetPolicyError> {
    if port == 0 {
        return Err(NetPolicyError::InvalidPort);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_canonical_dotted_quads() {
        assert_eq!(parse_ipv4_octets("192.168.0.20"), Some([192, 168, 0, 20]));
        assert_eq!(parse_ipv4_octets("127.0.0.1"), Some([127, 0, 0, 1]));
        assert_eq!(parse_ipv4_octets("010.1.1.1"), None);
        assert_eq!(parse_ipv4_octets("1.2.3"), None);
        assert_eq!(parse_ipv4_octets("1.2.3.4.5"), None);
        assert_eq!(parse_ipv4_octets("256.1.1.1"), None);
        assert_eq!(parse_ipv4_octets("frigate.local"), None);
        assert_eq!(parse_ipv4_octets(""), None);
    }

    #[test]
    fn classifies_private_loopback_and_link_local_as_lan() {
        assert!(is_lan_ipv4_octets([10, 0, 0, 5]));
        assert!(is_lan_ipv4_octets([172, 16, 0, 1]));
        assert!(is_lan_ipv4_octets([172, 31, 255, 254]));
        assert!(is_lan_ipv4_octets([192, 168, 1, 1]));
        assert!(is_lan_ipv4_octets([127, 0, 0, 1]));
        assert!(is_lan_ipv4_octets([169, 254, 10, 10]));

        assert!(!is_lan_ipv4_octets([172, 32, 0, 1]));
        assert!(!is_lan_ipv4_octets([203, 0, 113, 5]));
        assert!(!is_lan_ipv4_octets([0, 0, 0, 0]));
        assert!(!is_lan_ipv4_octets([255, 255, 255, 255]));
        assert!(!is_lan_ipv4_octets([100, 64, 0, 1]));
    }

    #[test]
    fn accepts_lan_literals_and_local_names() {
        assert_eq!(classify_host("192.168.0.20"), Ok(HostKind::Ipv4Lan));
        assert_eq!(classify_host("127.0.0.1"), Ok(HostKind::Ipv4Lan));
        assert_eq!(classify_host("169.254.4.5"), Ok(HostKind::Ipv4Lan));
        assert_eq!(classify_host("::1"), Ok(HostKind::Ipv6Lan));
        assert_eq!(classify_host("fd00::1"), Ok(HostKind::Ipv6Lan));
        assert_eq!(classify_host("fe80::1"), Ok(HostKind::Ipv6Lan));
        assert_eq!(classify_host("frigate.local"), Ok(HostKind::LocalName));
        assert_eq!(
            classify_host("Reolink-Doorbell.local"),
            Ok(HostKind::LocalName)
        );
    }

    #[test]
    fn rejects_public_literals_and_hostile_strings() {
        assert_eq!(
            classify_host("203.0.113.5"),
            Err(NetPolicyError::PublicAddress)
        );
        assert_eq!(classify_host("8.8.8.8"), Err(NetPolicyError::PublicAddress));
        assert_eq!(classify_host(""), Err(NetPolicyError::EmptyHost));
        assert_eq!(
            classify_host("http://192.168.0.20"),
            Err(NetPolicyError::ForbiddenByte { byte: b'/' })
        );
        assert_eq!(
            classify_host("192.168.0.20:5000"),
            Err(NetPolicyError::ForbiddenByte { byte: b':' })
        );
        assert_eq!(
            classify_host("user@192.168.0.20"),
            Err(NetPolicyError::ForbiddenByte { byte: b'@' })
        );
        assert_eq!(
            classify_host("192.168.0.20\r\nX: 1"),
            Err(NetPolicyError::ForbiddenByte { byte: b'\r' })
        );
        assert_eq!(
            classify_host(".local"),
            Err(NetPolicyError::ForbiddenByte { byte: b'.' })
        );
        assert_eq!(
            classify_host(&"a".repeat(MAX_HOST_BYTES + 1)),
            Err(NetPolicyError::HostTooLong)
        );
    }

    #[test]
    fn a_bare_name_that_is_not_link_local_is_refused() {
        for hostile in [
            "example.com",
            "localhost",
            "frigate.local.evil.example",
            "metadata.google.internal",
            "169.254.169.254.nip.io",
        ] {
            assert!(
                !is_local_host(hostile),
                "{hostile:?} must not count as a local device address"
            );
        }
    }

    #[test]
    fn an_ipv6_public_or_mapped_public_address_is_refused() {
        assert!(!is_local_host("2001:db8::1"));
        assert!(!is_local_host("::ffff:203.0.113.9"));
        assert!(is_local_host("::ffff:192.168.0.20"));
    }

    #[test]
    fn rejects_port_zero() {
        assert_eq!(validate_port(0), Err(NetPolicyError::InvalidPort));
        assert_eq!(validate_port(5000), Ok(()));
        assert_eq!(validate_port(80), Ok(()));
    }
}
