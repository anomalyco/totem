//! Pure network policy for the WiZ LAN adapter.
//!
//! WiZ lights speak JSON over UDP on one port, [`WIZ_PORT`], with no authentication. A light
//! answers whoever asked, at the address and port the question came from, so the adapter binds an
//! ephemeral port and every question and command is a datagram to a light on [`WIZ_PORT`]. The
//! one exception is the discovery question, which may also go to the limited broadcast address
//! [`WIZ_BROADCAST_HOST`].
//!
//! This module decides which addresses may appear in each role and nothing else: no socket is
//! opened, no name is resolved and no clock is read.
//!
//! # Why a device host is a literal
//!
//! A light is addressed by the IPv4 literal its reply came from. This module therefore accepts
//! only a strict dotted quad (no hostname, no port suffix, no shorthand) and requires it to be
//! private, loopback or link-local. A reply from a public address never becomes a destination
//! this adapter will talk to.

use std::fmt;

/// UDP port every WiZ light listens on.
pub const WIZ_PORT: u16 = 38_899;
/// The limited broadcast address the discovery question is sent to.
pub const WIZ_BROADCAST_HOST: &str = "255.255.255.255";

/// Largest datagram this adapter will parse, in bytes.
pub const MAX_DATAGRAM_BYTES: usize = 4_096;

/// Lowest dimming percentage a WiZ light accepts while on.
pub const MIN_DIMMING: u8 = 10;
/// Highest dimming percentage a WiZ light accepts.
pub const MAX_DIMMING: u8 = 100;

/// Lowest colour temperature a WiZ light accepts, in Kelvin.
pub const MIN_COLOR_TEMP_KELVIN: u32 = 2_200;
/// Highest colour temperature a WiZ light accepts, in Kelvin.
pub const MAX_COLOR_TEMP_KELVIN: u32 = 6_500;

/// Lowest Kelvin the shared `color_temp@1` schema accepts.
pub const MIN_SCHEMA_COLOR_TEMP_KELVIN: u32 = 1_000;
/// Highest Kelvin the shared `color_temp@1` schema accepts.
pub const MAX_SCHEMA_COLOR_TEMP_KELVIN: u32 = 20_000;

/// Why an address or a port cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPolicyError {
    /// The host string was empty.
    EmptyHost,
    /// The host was not a strict dotted-quad IPv4 literal.
    MalformedIpv4,
    /// The address is not private, loopback or link-local.
    NonLocalHost,
    /// The address is not a device (it is unspecified, broadcast or multicast).
    NotADeviceHost,
    /// The address may not be used in this role.
    NotPermittedTarget,
    /// The port was zero.
    ZeroPort,
}

impl fmt::Display for NetPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::EmptyHost => "host must not be empty",
            Self::MalformedIpv4 => "host must be a strict dotted-quad IPv4 literal",
            Self::NonLocalHost => "host must be a private, loopback or link-local IPv4 address",
            Self::NotADeviceHost => {
                "host must name one device, not a broadcast, group or unspecified address"
            }
            Self::NotPermittedTarget => {
                "host must be a local device or the limited broadcast address"
            }
            Self::ZeroPort => "port must not be zero",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for NetPolicyError {}

/// Parses a strict dotted-quad IPv4 literal into its four octets.
///
/// Strict on purpose: no leading zeros, no port suffix, no whitespace and no shorthand forms, so
/// one string has exactly one meaning and a device-supplied string cannot smuggle a second.
#[must_use]
pub fn parse_ipv4_octets(host: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut index = 0usize;
    for part in host.split('.') {
        if index >= 4 {
            return None;
        }
        let bytes = part.as_bytes();
        if bytes.is_empty() || bytes.len() > 3 {
            return None;
        }
        if bytes.len() > 1 && bytes.first() == Some(&b'0') {
            return None;
        }
        let mut value = 0u16;
        for byte in bytes {
            if !byte.is_ascii_digit() {
                return None;
            }
            let digit = u16::from(*byte).saturating_sub(u16::from(b'0'));
            value = value.checked_mul(10)?.checked_add(digit)?;
        }
        let slot = octets.get_mut(index)?;
        *slot = u8::try_from(value).ok()?;
        index = index.saturating_add(1);
    }
    if index != 4 {
        return None;
    }
    Some(octets)
}

/// Returns `true` for loopback, RFC 1918 private and RFC 3927 link-local IPv4 addresses.
#[must_use]
pub fn is_private_ipv4(octets: [u8; 4]) -> bool {
    let [first, second, _, _] = octets;
    match first {
        10 | 127 => true,
        172 => (16..=31).contains(&second),
        192 => second == 168,
        169 => second == 254,
        _ => false,
    }
}

/// Returns `true` for the limited broadcast address `255.255.255.255`.
#[must_use]
pub fn is_limited_broadcast(octets: [u8; 4]) -> bool {
    octets.iter().all(|octet| *octet == u8::MAX)
}

/// Returns `true` for the unspecified address `0.0.0.0`.
#[must_use]
pub fn is_unspecified_ipv4(octets: [u8; 4]) -> bool {
    octets.iter().all(|octet| *octet == 0)
}

/// Returns `true` for the IPv4 multicast range `224.0.0.0/4`.
#[must_use]
pub fn is_multicast_ipv4(octets: [u8; 4]) -> bool {
    let [first, _, _, _] = octets;
    (224..=239).contains(&first)
}

/// Returns `true` when `host` names a private, loopback or link-local address.
#[must_use]
pub fn is_local_host(host: &str) -> bool {
    parse_ipv4_octets(host).is_some_and(is_private_ipv4)
}

/// Returns `true` when `host` is the limited broadcast literal.
#[must_use]
pub fn is_broadcast_host(host: &str) -> bool {
    parse_ipv4_octets(host).is_some_and(is_limited_broadcast)
}

/// Rejects a host that cannot name one light on the LAN.
///
/// # Errors
///
/// [`NetPolicyError`] when the host is empty, not a strict dotted quad, a broadcast, group or
/// unspecified address, or not private, loopback or link-local.
pub fn validate_device_host(host: &str) -> Result<(), NetPolicyError> {
    if host.trim().is_empty() {
        return Err(NetPolicyError::EmptyHost);
    }
    let octets = parse_ipv4_octets(host).ok_or(NetPolicyError::MalformedIpv4)?;
    if is_unspecified_ipv4(octets) || is_multicast_ipv4(octets) || is_limited_broadcast(octets) {
        return Err(NetPolicyError::NotADeviceHost);
    }
    if !is_private_ipv4(octets) {
        return Err(NetPolicyError::NonLocalHost);
    }
    Ok(())
}

/// Rejects a bind host that is not the unspecified address or a local address.
///
/// # Errors
///
/// [`NetPolicyError`] when the host is empty, malformed or not a permitted bind address.
pub fn validate_bind_host(host: &str) -> Result<(), NetPolicyError> {
    if host.trim().is_empty() {
        return Err(NetPolicyError::EmptyHost);
    }
    let octets = parse_ipv4_octets(host).ok_or(NetPolicyError::MalformedIpv4)?;
    if is_unspecified_ipv4(octets) || is_private_ipv4(octets) {
        return Ok(());
    }
    Err(NetPolicyError::NotPermittedTarget)
}

/// Rejects a discovery destination that is neither a local address nor the limited broadcast.
///
/// A subnet-directed broadcast such as `192.168.1.255` is a private literal and is accepted.
///
/// # Errors
///
/// [`NetPolicyError`] when the host is empty, malformed or outside the permitted ranges.
pub fn validate_broadcast_host(host: &str) -> Result<(), NetPolicyError> {
    if host.trim().is_empty() {
        return Err(NetPolicyError::EmptyHost);
    }
    let octets = parse_ipv4_octets(host).ok_or(NetPolicyError::MalformedIpv4)?;
    if is_private_ipv4(octets) || is_limited_broadcast(octets) {
        return Ok(());
    }
    Err(NetPolicyError::NotPermittedTarget)
}

/// Rejects a zero UDP port.
///
/// # Errors
///
/// [`NetPolicyError::ZeroPort`] when `port` is zero.
pub fn validate_port(port: u16) -> Result<(), NetPolicyError> {
    if port == 0 {
        return Err(NetPolicyError::ZeroPort);
    }
    Ok(())
}

/// One IPv4 endpoint this adapter may send to.
///
/// A `String` host rather than a socket type keeps this module off the platform's address types
/// and makes a dotted quad enough to decide whether a destination is local.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WizEndpoint {
    /// Dotted-quad IPv4 literal.
    pub host: String,
    /// UDP port.
    pub port: u16,
}

impl WizEndpoint {
    /// Builds an endpoint from a host literal and a port.
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// Builds the endpoint of a light at `host` on the WiZ port.
    #[must_use]
    pub fn light(host: impl Into<String>) -> Self {
        Self::new(host, WIZ_PORT)
    }

    /// Returns `true` when this endpoint names one local light.
    #[must_use]
    pub fn is_local(&self) -> bool {
        self.port != 0 && validate_device_host(&self.host).is_ok()
    }

    /// Returns `true` when this endpoint may receive a discovery question: a local light, a
    /// subnet-directed broadcast inside a private range, or the limited broadcast address.
    #[must_use]
    pub fn is_permitted_target(&self) -> bool {
        self.port != 0 && (is_local_host(&self.host) || is_broadcast_host(&self.host))
    }

    /// Returns a stable `host:port` key for logs and correlation.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_dotted_quads_parse_and_sloppy_ones_do_not() {
        assert_eq!(parse_ipv4_octets("192.168.1.10"), Some([192, 168, 1, 10]));
        assert_eq!(
            parse_ipv4_octets("255.255.255.255"),
            Some([255, 255, 255, 255])
        );
        for bad in [
            "",
            "192.168.1",
            "192.168.1.1.1",
            "192.168.01.1",
            "192.168.1.256",
            "192.168.1.1:38899",
            " 192.168.1.1",
            "fe80::1",
            "wiz.local",
        ] {
            assert!(parse_ipv4_octets(bad).is_none(), "{bad:?} must not parse");
        }
    }

    #[test]
    fn a_light_must_be_one_local_address() {
        assert!(validate_device_host("192.168.1.10").is_ok());
        assert!(validate_device_host("127.0.0.1").is_ok());
        assert!(validate_device_host("169.254.3.3").is_ok());
        assert_eq!(
            validate_device_host("203.0.113.9"),
            Err(NetPolicyError::NonLocalHost)
        );
        assert_eq!(
            validate_device_host("255.255.255.255"),
            Err(NetPolicyError::NotADeviceHost)
        );
        assert_eq!(
            validate_device_host("239.255.255.250"),
            Err(NetPolicyError::NotADeviceHost)
        );
        assert_eq!(
            validate_device_host("0.0.0.0"),
            Err(NetPolicyError::NotADeviceHost)
        );
        assert_eq!(validate_device_host(""), Err(NetPolicyError::EmptyHost));
    }

    #[test]
    fn bind_and_broadcast_follow_their_own_rules() {
        assert!(validate_bind_host("0.0.0.0").is_ok());
        assert!(validate_bind_host("192.168.1.2").is_ok());
        assert!(validate_bind_host("203.0.113.9").is_err());
        assert!(validate_broadcast_host(WIZ_BROADCAST_HOST).is_ok());
        assert!(validate_broadcast_host("192.168.1.255").is_ok());
        assert!(validate_broadcast_host("203.0.113.255").is_err());
        assert!(validate_broadcast_host("239.255.255.250").is_err());
    }

    #[test]
    fn endpoints_know_their_role() {
        let light = WizEndpoint::light("192.168.1.40");
        assert_eq!(light.port, WIZ_PORT);
        assert!(light.is_local());
        assert!(light.is_permitted_target());
        let everyone = WizEndpoint::new(WIZ_BROADCAST_HOST, WIZ_PORT);
        assert!(!everyone.is_local());
        assert!(everyone.is_permitted_target());
        assert!(!WizEndpoint::new("192.168.1.40", 0).is_local());
        assert!(!WizEndpoint::new("8.8.8.8", WIZ_PORT).is_permitted_target());
        assert_eq!(light.key(), "192.168.1.40:38899");
    }

    #[test]
    fn ports_must_be_non_zero() {
        assert!(validate_port(WIZ_PORT).is_ok());
        assert_eq!(validate_port(0), Err(NetPolicyError::ZeroPort));
    }
}
