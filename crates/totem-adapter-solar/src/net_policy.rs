//! Pure LAN-only host, port and scheme policy.
//!
//! This adapter talks to hardware on the operator's own network — an Enphase IQ Gateway, a
//! SunSpec Modbus TCP server or a DSMR P1 serial-to-TCP bridge — and must never reach the public
//! internet, a cloud-metadata address or a link-local service it was not configured for. Three
//! checks enforce that, and all three are pure:
//!
//! - [`validate_host`] rejects a configured host that is not a plain hostname or a private IPv4
//!   literal. A URL, a `host:port` pair, a path, a userinfo prefix or any control byte is refused
//!   before a socket is ever created, a *public* IPv4 literal is refused outright, and a
//!   well-known cloud-metadata literal is refused even though it sits inside a link-local range.
//! - [`validate_port`] rejects port `0`.
//! - [`validate_scheme`] accepts only `http` and `https`, so no other URL scheme can be smuggled
//!   into the Enphase request target.
//!
//! A hostname is not resolved here: resolution is an effect, so the shell resolves it and then
//! requires every resolved address to fall inside the adapter's declared egress CIDRs (see
//! `crate::adapter`). Doing the literal check purely and the resolved check in the shell is what
//! keeps a DNS answer from redirecting the adapter after configuration time.
//!
//! # Sources
//!
//! - RFC 1918 (private IPv4 ranges): <https://www.rfc-editor.org/rfc/rfc1918>
//! - RFC 6761 §6.3 (loopback and the `.local` namespace):
//!   <https://www.rfc-editor.org/rfc/rfc6761>
//! - RFC 3927 (IPv4 link-local `169.254.0.0/16`): <https://www.rfc-editor.org/rfc/rfc3927>
//! - Cloud-metadata address list used by `totem-adapter-sdk`'s HTTP egress guard, which this
//!   module mirrors so a literal cannot slip past either check:
//!   `crates/totem-adapter-sdk/src/http.rs`.

use std::fmt;

/// Default TCP port of the Enphase IQ Gateway's local HTTPS interface.
pub const DEFAULT_ENVOY_HTTPS_PORT: u16 = 443;

/// Default TCP port of the Enphase IQ Gateway's local HTTP interface.
///
/// Older firmware answers plain HTTP; software 7 and later require HTTPS with a bearer token.
pub const DEFAULT_ENVOY_HTTP_PORT: u16 = 80;

/// Default TCP port of a SunSpec Modbus TCP server.
///
/// SolarEdge defaults to 1502, most other vendors to 502; both are accepted and the port is
/// always configurable.
pub const DEFAULT_MODBUS_PORT: u16 = 502;

/// Default TCP port of a DSMR P1 serial-to-TCP bridge.
///
/// There is no standard port: 1502 is a common choice for P1 bridges, and 23 (telnet) is used by
/// some. The port is always configurable.
pub const DEFAULT_DSMR_PORT: u16 = 1502;

/// Largest accepted host string, in bytes (RFC 1035 name length).
pub const MAX_HOST_BYTES: usize = 253;

/// IPv4 literals that must never be dialled even though they sit inside a LAN range.
///
/// These are the cloud-metadata endpoints a misconfigured or hostile configuration could try to
/// reach through a link-local or carrier-grade-NAT address.
pub const CLOUD_METADATA_IPV4: &[[u8; 4]] = &[
    [169, 254, 169, 254],
    [169, 254, 170, 2],
    [169, 254, 170, 23],
    [100, 100, 100, 200],
];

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
    /// The host was a well-known cloud-metadata IPv4 literal.
    CloudMetadataLiteral {
        /// The rejected address.
        octets: [u8; 4],
    },
    /// Port `0` is not a device port.
    InvalidPort,
    /// The URL scheme was not `http` or `https`.
    UnsupportedScheme,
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
            Self::CloudMetadataLiteral { octets } => write!(
                f,
                "host {}.{}.{}.{} is a cloud-metadata address and is never dialled",
                octets[0], octets[1], octets[2], octets[3]
            ),
            Self::InvalidPort => f.write_str("port must not be 0"),
            Self::UnsupportedScheme => f.write_str("scheme must be http or https"),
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

/// Returns `true` for a well-known cloud-metadata IPv4 literal.
#[must_use]
pub fn is_cloud_metadata_ipv4_octets(octets: [u8; 4]) -> bool {
    CLOUD_METADATA_IPV4.contains(&octets)
}

/// Classifies and validates a configured host.
///
/// # Errors
///
/// [`NetPolicyError::EmptyHost`], [`NetPolicyError::HostTooLong`],
/// [`NetPolicyError::ForbiddenByte`], [`NetPolicyError::CloudMetadataLiteral`] or
/// [`NetPolicyError::PublicIpv4Literal`].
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
        Some(octets) if is_cloud_metadata_ipv4_octets(octets) => {
            Err(NetPolicyError::CloudMetadataLiteral { octets })
        }
        Some(octets) if is_lan_ipv4_octets(octets) => Ok(HostKind::Ipv4Lan),
        Some(octets) => Err(NetPolicyError::PublicIpv4Literal { octets }),
        None => Ok(HostKind::Name),
    }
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

/// Validates a URL scheme, returning the canonical lowercase spelling.
///
/// # Errors
///
/// [`NetPolicyError::UnsupportedScheme`] for anything but `http` and `https`.
pub fn validate_scheme(raw: &str) -> Result<&'static str, NetPolicyError> {
    match raw {
        "http" => Ok("http"),
        "https" => Ok("https"),
        _ => Err(NetPolicyError::UnsupportedScheme),
    }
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
        assert_eq!(parse_ipv4_octets("envoy.local"), None);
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
    fn accepts_lan_literals_and_hostnames() {
        assert_eq!(validate_host("192.168.0.20"), Ok(HostKind::Ipv4Lan));
        assert_eq!(validate_host("127.0.0.1"), Ok(HostKind::Ipv4Lan));
        assert_eq!(validate_host("envoy.local"), Ok(HostKind::Name));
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
            validate_host("https://192.168.0.20"),
            Err(NetPolicyError::ForbiddenByte { byte: b':' })
        );
        assert_eq!(
            validate_host("192.168.0.20:502"),
            Err(NetPolicyError::ForbiddenByte { byte: b':' })
        );
        assert_eq!(
            validate_host("192.168.0.20/production.json"),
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
    fn cloud_metadata_literals_are_refused_even_though_link_local() {
        for octets in CLOUD_METADATA_IPV4 {
            let literal = format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]);
            assert!(
                matches!(
                    validate_host(&literal),
                    Err(NetPolicyError::CloudMetadataLiteral { .. })
                ),
                "{literal} must be refused"
            );
            assert!(is_cloud_metadata_ipv4_octets(*octets));
        }
        // A neighbouring link-local address is still a legitimate LAN device.
        let neighbour = format!("{}.{}.{}.{}", 169, 254, 169, 253);
        assert_eq!(validate_host(&neighbour), Ok(HostKind::Ipv4Lan));
    }

    #[test]
    fn rejects_port_zero_and_foreign_schemes() {
        assert_eq!(validate_port(0), Err(NetPolicyError::InvalidPort));
        assert_eq!(validate_port(DEFAULT_MODBUS_PORT), Ok(()));
        assert_eq!(validate_port(DEFAULT_ENVOY_HTTPS_PORT), Ok(()));
        assert_eq!(validate_port(DEFAULT_DSMR_PORT), Ok(()));

        assert_eq!(validate_scheme("http"), Ok("http"));
        assert_eq!(validate_scheme("https"), Ok("https"));
        assert_eq!(
            validate_scheme("HTTPS"),
            Err(NetPolicyError::UnsupportedScheme)
        );
        assert_eq!(
            validate_scheme("file"),
            Err(NetPolicyError::UnsupportedScheme)
        );
        assert_eq!(
            validate_scheme("ftp"),
            Err(NetPolicyError::UnsupportedScheme)
        );
    }
}
