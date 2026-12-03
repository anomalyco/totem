//! Pure LAN-only host, port and bind policy.
//!
//! This adapter has two very different network shapes and both must stay on the operator's own
//! network:
//!
//! - the **OpenEVSE** transport dials a device, so a configured host must be a private IPv4
//!   literal or a plain hostname the shell resolves and re-checks;
//! - the **OCPP 1.6J** transport *listens*, because a charge point dials its central system. A
//!   listener therefore has no host to resolve: it binds an address, and that address must be a
//!   local one. [`validate_bind`] accepts loopback, RFC 1918, RFC 3927 link-local and the
//!   unspecified address (all local interfaces) and refuses everything else, including any
//!   globally routable literal and any hostname.
//!
//! Nothing here resolves a name or opens a socket: both are effects, and the shell performs them
//! after these checks. Refusing a public literal *before* a socket exists is what keeps a
//! configuration mistake from turning a local charger adapter into an internet client.
//!
//! # Sources
//!
//! - RFC 1918 (private IPv4 ranges): <https://www.rfc-editor.org/rfc/rfc1918>
//! - RFC 3927 (IPv4 link-local `169.254.0.0/16`): <https://www.rfc-editor.org/rfc/rfc3927>
//! - RFC 6761 §6.3 (loopback and the `.local` namespace):
//!   <https://www.rfc-editor.org/rfc/rfc6761>

use std::fmt;

/// Default TCP port an OpenEVSE WiFi gateway serves its HTTP API on.
///
/// The firmware's own API reference lists `http://openevse.local` as the default server, which is
/// plain HTTP on port 80.
pub const DEFAULT_OPENEVSE_PORT: u16 = 80;

/// Default TCP port this adapter listens on when it acts as an OCPP 1.6J central system.
///
/// A charge point is configured with a WebSocket URL, so the port is the operator's choice; 8000
/// is a common plain-`ws` central-system port and is only a default.
pub const DEFAULT_OCPP_PORT: u16 = 8000;

/// Largest accepted host string, in bytes (RFC 1035 name length).
pub const MAX_HOST_BYTES: usize = 253;

/// Largest accepted charge point identity, in bytes.
///
/// OCPP 1.6 does not fix a length for the identity in the WebSocket URL; this bound keeps a
/// hostile handshake from making the shell allocate.
pub const MAX_IDENTITY_BYTES: usize = 64;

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
    /// A listener cannot bind a hostname, only an address.
    BindMustBeLiteral,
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
                "address {}.{}.{}.{} is not a private, loopback, link-local or unspecified address",
                octets[0], octets[1], octets[2], octets[3]
            ),
            Self::InvalidPort => f.write_str("port must not be 0"),
            Self::BindMustBeLiteral => {
                f.write_str("a listener must bind an IPv4 literal, not a hostname")
            }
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
/// Everything else — including shared address space and every globally routable address — is
/// treated as not local. The unspecified address is *not* local for a dial target; see
/// [`validate_bind`] for the listener rule.
#[must_use]
pub fn is_lan_ipv4_octets(octets: [u8; 4]) -> bool {
    let [a, b, ..] = octets;
    let loopback = a == 127;
    let rfc1918 = a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
    let link_local = a == 169 && b == 254;
    loopback || rfc1918 || link_local
}

/// Classifies and validates a host this adapter will *dial*.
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

/// Validates an address this adapter will *bind* a listener on.
///
/// The unspecified address (`0.0.0.0`) is accepted because a central system a charge point has to
/// reach cannot be loopback-only in every deployment, and because it is still a local interface
/// list rather than a remote destination. Every other accepted value is a local literal.
///
/// # Errors
///
/// [`NetPolicyError::EmptyHost`], [`NetPolicyError::HostTooLong`],
/// [`NetPolicyError::ForbiddenByte`], [`NetPolicyError::BindMustBeLiteral`] or
/// [`NetPolicyError::PublicIpv4Literal`].
pub fn validate_bind(raw: &str) -> Result<[u8; 4], NetPolicyError> {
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
    let Some(octets) = parse_ipv4_octets(raw) else {
        return Err(NetPolicyError::BindMustBeLiteral);
    };
    if octets == [0, 0, 0, 0] || is_lan_ipv4_octets(octets) {
        return Ok(octets);
    }
    Err(NetPolicyError::PublicIpv4Literal { octets })
}

/// Validates a device or listener port.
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

/// Validates a charge point identity taken from a WebSocket request target.
///
/// The identity is the last path segment of the URL a charge point dials, so it must be a short
/// run of URL-safe characters and nothing else.
///
/// # Errors
///
/// [`NetPolicyError::EmptyHost`], [`NetPolicyError::HostTooLong`] or
/// [`NetPolicyError::ForbiddenByte`].
pub fn validate_identity(raw: &str) -> Result<(), NetPolicyError> {
    if raw.is_empty() {
        return Err(NetPolicyError::EmptyHost);
    }
    if raw.len() > MAX_IDENTITY_BYTES {
        return Err(NetPolicyError::HostTooLong);
    }
    for byte in raw.bytes() {
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')) {
            return Err(NetPolicyError::ForbiddenByte { byte });
        }
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(NetPolicyError::ForbiddenByte { byte: b'.' });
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
        assert_eq!(parse_ipv4_octets("openevse.local"), None);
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
    fn accepts_lan_literals_and_hostnames_for_a_dial() {
        assert_eq!(validate_host("192.168.0.20"), Ok(HostKind::Ipv4Lan));
        assert_eq!(validate_host("127.0.0.1"), Ok(HostKind::Ipv4Lan));
        assert_eq!(validate_host("openevse.local"), Ok(HostKind::Name));
        assert_eq!(validate_host("localhost"), Ok(HostKind::Name));
    }

    #[test]
    fn rejects_public_literals_and_hostile_dial_strings() {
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
            validate_host("192.168.0.20/status"),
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
    fn a_listener_binds_local_literals_and_the_unspecified_address_only() {
        assert_eq!(validate_bind("0.0.0.0"), Ok([0, 0, 0, 0]));
        assert_eq!(validate_bind("127.0.0.1"), Ok([127, 0, 0, 1]));
        assert_eq!(validate_bind("192.168.1.10"), Ok([192, 168, 1, 10]));
        assert_eq!(
            validate_bind("203.0.113.5"),
            Err(NetPolicyError::PublicIpv4Literal {
                octets: [203, 0, 113, 5]
            })
        );
        assert_eq!(
            validate_bind("localhost"),
            Err(NetPolicyError::BindMustBeLiteral)
        );
        assert_eq!(
            validate_bind("192.168.1.10:8000"),
            Err(NetPolicyError::ForbiddenByte { byte: b':' })
        );
        assert_eq!(validate_bind(""), Err(NetPolicyError::EmptyHost));
    }

    #[test]
    fn identities_are_short_and_url_safe() {
        assert_eq!(validate_identity("CP-001"), Ok(()));
        assert_eq!(validate_identity("openevse-7b2c"), Ok(()));
        assert_eq!(validate_identity(""), Err(NetPolicyError::EmptyHost));
        assert_eq!(
            validate_identity("cp/../etc"),
            Err(NetPolicyError::ForbiddenByte { byte: b'/' })
        );
        assert_eq!(
            validate_identity("cp 1"),
            Err(NetPolicyError::ForbiddenByte { byte: b' ' })
        );
        assert_eq!(
            validate_identity(&"a".repeat(MAX_IDENTITY_BYTES + 1)),
            Err(NetPolicyError::HostTooLong)
        );
    }

    #[test]
    fn rejects_port_zero() {
        assert_eq!(validate_port(0), Err(NetPolicyError::InvalidPort));
        assert_eq!(validate_port(DEFAULT_OPENEVSE_PORT), Ok(()));
        assert_eq!(validate_port(DEFAULT_OCPP_PORT), Ok(()));
    }
}
