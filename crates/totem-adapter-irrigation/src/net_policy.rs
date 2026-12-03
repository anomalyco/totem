//! Pure LAN-only host and port policy for the OpenSprinkler adapter.
//!
//! An irrigation controller is a device on the operator's own network: this adapter must never
//! reach the public internet, a cloud-metadata address or an arbitrary link-local service. Two
//! checks enforce that, and both are pure:
//!
//! - [`validate_host`] rejects a configured host that is not a plain hostname or a private IPv4
//!   literal. A URL, a `host:port` pair, a path, a userinfo prefix or any control byte is refused
//!   before a socket is created, and a *public* IPv4 literal is refused outright.
//! - [`validate_port`] rejects port `0`.
//!
//! A hostname is deliberately **not** resolved here: resolution is an effect, so the shell
//! resolves it and then requires every resolved address to fall inside the adapter's declared
//! egress CIDRs (see `crate::adapter`). Doing the literal check purely and the resolved check in
//! the shell is what keeps a DNS answer from redirecting the adapter after configuration time.
//!
//! # Sources
//!
//! - RFC 1918 (private IPv4 ranges): <https://www.rfc-editor.org/rfc/rfc1918>
//! - RFC 6761 §6.3 (loopback and the `.local` namespace):
//!   <https://www.rfc-editor.org/rfc/rfc6761>
//! - RFC 3927 (IPv4 link-local `169.254.0.0/16`):
//!   <https://www.rfc-editor.org/rfc/rfc3927>

use std::fmt;

/// Default HTTP port of an OpenSprinkler controller.
///
/// The firmware's user manual states the default HTTP port is `80` on OpenSprinkler v3 and v4
/// and `8080` on OSPi, and that the port is configurable
/// (<https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_7_manual/>). A deployment
/// configures the port it actually uses; this constant is only the default for the common case.
pub const DEFAULT_HTTP_PORT: u16 = 80;

/// Largest accepted host string, in bytes (RFC 1035 name length).
pub const MAX_HOST_BYTES: usize = 253;

/// How a configured host was classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// A private, loopback or link-local IPv4 literal.
    Ipv4Lan,
    /// A hostname that still has to be resolved and checked by the shell.
    Name,
}

/// Everything that can go wrong validating a configured endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPolicyError {
    /// The host string was empty.
    EmptyHost,
    /// The host string exceeded [`MAX_HOST_BYTES`].
    HostTooLong,
    /// The host string carried a byte that is not part of a hostname or an IPv4 literal.
    ForbiddenByte {
        /// The offending byte.
        byte: u8,
    },
    /// The host was an IPv4 literal outside every private, loopback or link-local range.
    PublicIpv4Literal {
        /// The rejected address.
        octets: [u8; 4],
    },
    /// Port `0` is not a device port.
    InvalidPort,
}

impl fmt::Display for NetPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyHost => f.write_str("host must not be empty"),
            Self::HostTooLong => write!(f, "host exceeds {MAX_HOST_BYTES} bytes"),
            Self::ForbiddenByte { byte } => {
                write!(f, "host contains the forbidden byte 0x{byte:02x}")
            }
            Self::PublicIpv4Literal { octets } => write!(
                f,
                "host {}.{}.{}.{} is not a private, loopback or link-local address",
                octets[0], octets[1], octets[2], octets[3]
            ),
            Self::InvalidPort => f.write_str("port must not be 0"),
        }
    }
}

impl std::error::Error for NetPolicyError {}

/// Parses a dotted-quad IPv4 literal.
///
/// Returns `None` for anything that is not exactly four decimal octets in `0..=255` with no
/// leading zeros, so `010.1.1.1` and `1.2.3` are hostnames rather than addresses.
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
        octets[count] = part.parse::<u16>().ok().filter(|value| *value <= 255)? as u8;
        count += 1;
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
    let [a, b, ..] = octets;
    let loopback = a == 127;
    let rfc1918 = a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
    let link_local = a == 169 && b == 254;
    loopback || rfc1918 || link_local
}

/// Classifies and validates a configured host.
///
/// # Errors
///
/// [`NetPolicyError::EmptyHost`], [`NetPolicyError::HostTooLong`],
/// [`NetPolicyError::ForbiddenByte`] or [`NetPolicyError::PublicIpv4Literal`].
pub fn validate_host(raw: &str) -> Result<HostKind, NetPolicyError> {
    if raw.is_empty() {
        return Err(NetPolicyError::EmptyHost);
    }
    if raw.len() > MAX_HOST_BYTES {
        return Err(NetPolicyError::HostTooLong);
    }
    for byte in raw.bytes() {
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')) {
            return Err(NetPolicyError::ForbiddenByte { byte });
        }
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(NetPolicyError::ForbiddenByte { byte: b'.' });
    }

    match parse_ipv4_octets(raw) {
        Some(octets) if is_lan_ipv4_octets(octets) => Ok(HostKind::Ipv4Lan),
        Some(octets) => Err(NetPolicyError::PublicIpv4Literal { octets }),
        None => Ok(HostKind::Name),
    }
}

/// Validates a controller port.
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
        assert_eq!(parse_ipv4_octets("garden-os"), None);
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
    fn accepts_lan_literals_and_controller_hostnames() {
        assert_eq!(validate_host("192.168.0.20"), Ok(HostKind::Ipv4Lan));
        assert_eq!(validate_host("127.0.0.1"), Ok(HostKind::Ipv4Lan));
        assert_eq!(validate_host("garden-os"), Ok(HostKind::Name));
        assert_eq!(validate_host("garden-os.lan"), Ok(HostKind::Name));
        assert_eq!(validate_host("os-a1b2c3.local"), Ok(HostKind::Name));
        assert_eq!(validate_host("localhost"), Ok(HostKind::Name));
    }

    #[test]
    fn rejects_public_literals_and_hostile_strings() {
        assert_eq!(
            validate_host("203.0.113.5"),
            Err(NetPolicyError::PublicIpv4Literal {
                octets: [203, 0, 113, 5]
            })
        );
        assert_eq!(validate_host(""), Err(NetPolicyError::EmptyHost));
        assert_eq!(
            validate_host("http://192.168.0.20"),
            Err(NetPolicyError::ForbiddenByte { byte: b':' })
        );
        assert_eq!(
            validate_host("192.168.0.20:80"),
            Err(NetPolicyError::ForbiddenByte { byte: b':' })
        );
        assert_eq!(
            validate_host("192.168.0.20/jc"),
            Err(NetPolicyError::ForbiddenByte { byte: b'/' })
        );
        assert_eq!(
            validate_host("user@192.168.0.20"),
            Err(NetPolicyError::ForbiddenByte { byte: b'@' })
        );
        assert_eq!(
            validate_host("192.168.0.20\r\nX: 1"),
            Err(NetPolicyError::ForbiddenByte { byte: b'\r' })
        );
        assert_eq!(
            validate_host(".local"),
            Err(NetPolicyError::ForbiddenByte { byte: b'.' })
        );
        assert_eq!(
            validate_host(&"a".repeat(MAX_HOST_BYTES + 1)),
            Err(NetPolicyError::HostTooLong)
        );
    }

    #[test]
    fn rejects_port_zero() {
        assert_eq!(validate_port(0), Err(NetPolicyError::InvalidPort));
        assert_eq!(validate_port(DEFAULT_HTTP_PORT), Ok(()));
        assert_eq!(validate_port(8080), Ok(()));
    }
}
