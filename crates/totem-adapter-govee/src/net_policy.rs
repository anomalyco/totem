//! Pure network policy for the Govee LAN adapter.
//!
//! The Govee LAN protocol is IPv4 only: devices answer a multicast scan on
//! [`GOVEE_MULTICAST_HOST`]:[`GOVEE_SCAN_PORT`], the adapter listens on
//! [`GOVEE_LISTEN_PORT`], and every command is a unicast datagram to the device on
//! [`GOVEE_COMMAND_PORT`]. This module decides which addresses may appear in each role and
//! nothing else: no socket is opened, no name is resolved and no clock is read.
//!
//! # Why a device host is a literal
//!
//! A Govee device is addressed by the IPv4 literal its scan reply carries. This module therefore
//! accepts only a strict dotted quad — no hostname, no port suffix, no shorthand — and requires
//! it to be private, loopback or link-local. A device that answers from a public address never
//! becomes a destination this adapter will talk to. The one exception is the multicast scan
//! address, which is a protocol constant rather than a device and can never name a host.

use std::fmt;

/// The IPv4 multicast group the Govee LAN scan is sent to.
pub const GOVEE_MULTICAST_HOST: &str = "239.255.255.250";
/// UDP port the multicast scan is sent to.
pub const GOVEE_SCAN_PORT: u16 = 4001;
/// UDP port the adapter binds to receive scan and status replies.
pub const GOVEE_LISTEN_PORT: u16 = 4002;
/// UDP port a device accepts commands on.
pub const GOVEE_COMMAND_PORT: u16 = 4003;

/// Largest datagram this adapter will parse, in bytes.
pub const MAX_DATAGRAM_BYTES: usize = 8_192;

/// Lowest brightness percentage a Govee device accepts (`0` is not a brightness).
pub const MIN_BRIGHTNESS: u8 = 1;
/// Highest brightness percentage a Govee device accepts.
pub const MAX_BRIGHTNESS: u8 = 100;

/// Lowest colour temperature a Govee device accepts, in Kelvin.
pub const MIN_COLOR_TEMP_KELVIN: u32 = 2_000;
/// Highest colour temperature a Govee device accepts, in Kelvin.
pub const MAX_COLOR_TEMP_KELVIN: u32 = 9_000;

/// Lowest Kelvin the canonical `color_temp@1` schema accepts.
pub const MIN_SCHEMA_COLOR_TEMP_KELVIN: u32 = 1_000;
/// Highest Kelvin the canonical `color_temp@1` schema accepts.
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
    /// The address is not a device (it is unspecified or multicast).
    NotADeviceHost,
    /// The address may not be used as a bind or scan target.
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
                "host must name a unicast device, not a group or unspecified address"
            }
            Self::NotPermittedTarget => "host must be a local device or the Govee multicast group",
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
        if value > 255 {
            return None;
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

/// Returns `true` for the IPv4 multicast range `224.0.0.0/4`.
#[must_use]
pub fn is_multicast_ipv4(octets: [u8; 4]) -> bool {
    let [first, _, _, _] = octets;
    (224..=239).contains(&first)
}

/// Returns `true` for the unspecified address `0.0.0.0`.
#[must_use]
pub fn is_unspecified_ipv4(octets: [u8; 4]) -> bool {
    octets.iter().all(|octet| *octet == 0)
}

/// Returns `true` when `host` names a private, loopback or link-local device.
#[must_use]
pub fn is_local_host(host: &str) -> bool {
    parse_ipv4_octets(host)
        .map(is_private_ipv4)
        .unwrap_or(false)
}

/// Returns `true` when `host` is any IPv4 multicast literal.
#[must_use]
pub fn is_multicast_host(host: &str) -> bool {
    parse_ipv4_octets(host)
        .map(is_multicast_ipv4)
        .unwrap_or(false)
}

/// Rejects a host that cannot name a LAN device.
///
/// # Errors
///
/// [`NetPolicyError`] when the host is empty, not a strict dotted quad, or not private,
/// loopback or link-local.
pub fn validate_device_host(host: &str) -> Result<(), NetPolicyError> {
    if host.trim().is_empty() {
        return Err(NetPolicyError::EmptyHost);
    }
    let octets = parse_ipv4_octets(host).ok_or(NetPolicyError::MalformedIpv4)?;
    if is_unspecified_ipv4(octets) || is_multicast_ipv4(octets) {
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

/// Rejects a scan target that is neither a local device nor a multicast group.
///
/// # Errors
///
/// [`NetPolicyError`] when the host is empty, malformed or outside the permitted ranges.
pub fn validate_scan_target_host(host: &str) -> Result<(), NetPolicyError> {
    if host.trim().is_empty() {
        return Err(NetPolicyError::EmptyHost);
    }
    let octets = parse_ipv4_octets(host).ok_or(NetPolicyError::MalformedIpv4)?;
    if is_private_ipv4(octets) || is_multicast_ipv4(octets) {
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GoveeEndpoint {
    /// Dotted-quad IPv4 literal.
    pub host: String,
    /// UDP port.
    pub port: u16,
}

impl GoveeEndpoint {
    /// Builds an endpoint from a host literal and a port.
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// Builds the command endpoint of a device whose scan reply came from `host`.
    #[must_use]
    pub fn command(host: impl Into<String>) -> Self {
        Self::new(host, GOVEE_COMMAND_PORT)
    }

    /// Returns `true` when this endpoint names a local unicast device.
    #[must_use]
    pub fn is_local(&self) -> bool {
        self.port != 0 && is_local_host(&self.host)
    }

    /// Returns `true` when this endpoint may be used as an explicitly configured target.
    ///
    /// That is a local device or the multicast scan group, both with a non-zero port.
    #[must_use]
    pub fn is_permitted_target(&self) -> bool {
        self.port != 0 && (is_local_host(&self.host) || is_multicast_host(&self.host))
    }

    /// Returns `true` when this endpoint is a multicast group.
    #[must_use]
    pub fn is_multicast(&self) -> bool {
        self.port != 0 && is_multicast_host(&self.host)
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
        assert_eq!(parse_ipv4_octets("127.0.0.1"), Some([127, 0, 0, 1]));
        for bad in [
            "",
            "192.168.1",
            "192.168.1.1.1",
            "192.168.01.1",
            "192.168.1.256",
            "192.168.1.1:4003",
            " 192.168.1.1",
            "fe80::1",
            "example.test",
        ] {
            assert!(parse_ipv4_octets(bad).is_none(), "{bad:?} must not parse");
        }
    }

    #[test]
    fn private_ranges_are_recognised_and_public_ones_are_not() {
        for host in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.9",
            "127.0.0.1",
            "169.254.4.4",
        ] {
            assert!(is_local_host(host), "{host} must be local");
        }
        for host in [
            "203.0.113.9",
            "198.51.100.7",
            "198.51.100.8",
            "203.0.113.5",
            "239.255.255.250",
            "0.0.0.0",
        ] {
            assert!(!is_local_host(host), "{host} must not be a local device");
        }
    }

    #[test]
    fn the_govee_group_is_the_only_multicast_target_we_name() {
        assert!(is_multicast_host(GOVEE_MULTICAST_HOST));
        assert!(!is_multicast_host("192.168.1.10"));
        let group = GoveeEndpoint::new(GOVEE_MULTICAST_HOST, GOVEE_SCAN_PORT);
        assert!(group.is_multicast());
        assert!(group.is_permitted_target());
        assert!(!group.is_local());
    }

    #[test]
    fn a_device_host_must_be_a_local_unicast_literal() {
        assert!(validate_device_host("192.168.1.10").is_ok());
        assert!(validate_device_host("127.0.0.1").is_ok());
        assert_eq!(
            validate_device_host("203.0.113.9"),
            Err(NetPolicyError::NonLocalHost)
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
    fn bind_and_scan_targets_follow_separate_rules() {
        assert!(validate_bind_host("0.0.0.0").is_ok());
        assert!(validate_bind_host("127.0.0.1").is_ok());
        assert_eq!(
            validate_bind_host("203.0.113.9"),
            Err(NetPolicyError::NotPermittedTarget)
        );

        assert!(validate_scan_target_host(GOVEE_MULTICAST_HOST).is_ok());
        assert!(validate_scan_target_host("192.168.1.10").is_ok());
        assert_eq!(
            validate_scan_target_host("203.0.113.5"),
            Err(NetPolicyError::NotPermittedTarget)
        );
    }

    #[test]
    fn ports_must_be_non_zero() {
        assert!(validate_port(GOVEE_COMMAND_PORT).is_ok());
        assert_eq!(validate_port(0), Err(NetPolicyError::ZeroPort));
    }
}
