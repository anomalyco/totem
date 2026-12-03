//! The pure network-location validator: which hosts, ports and URIs this adapter may reach.
//!
//! An Apple TV is a device on the household network, so every endpoint this adapter talks to has
//! to be a *local* one. This module is the only place that decides what "local" means, and it is
//! a pure function of the text it is handed — no resolver, no socket, no clock.
//!
//! # What is accepted
//!
//! - IPv4 loopback (`127.0.0.0/8`) and the three RFC 1918 private blocks;
//! - IPv6 loopback (`::1`) and the unique-local range (`fc00::/7`);
//! - an IPv4-mapped IPv6 address whose embedded IPv4 address passes the rule above;
//! - a single-label name (`appletv`) or a name ending in one of [`ALLOWED_NAME_SUFFIXES`], which
//!   is what mDNS and a household resolver hand out.
//!
//! # What is refused
//!
//! - any other address, because it is a public host and this adapter is local-first;
//! - the IPv4 and IPv6 link-local ranges, which include the cloud metadata endpoints an SSRF
//!   attempt aims for;
//! - the well-known metadata hostnames, checked before the suffix rule so a `.local`-looking
//!   alias cannot smuggle one in;
//! - a URI with userinfo, a query string in a path, a control character, or a host that fails the
//!   rules above.
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::endpoint;
//!
//! assert_eq!(endpoint::airplay_url("192.168.1.20", 7000, "/info")?, "http://192.168.1.20:7000/info");
//! assert!(endpoint::validate_host("8.8.8.8").is_err(), "a public host is refused");
//! assert!(endpoint::validate_host("169.254.169.254").is_err(), "a metadata address is refused");
//! # Ok::<(), endpoint::EndpointError>(())
//! ```

use std::fmt;

/// Default AirPlay HTTP port.
pub const DEFAULT_AIRPLAY_PORT: u16 = 7000;
/// Default Companion Link TCP port.
pub const DEFAULT_COMPANION_PORT: u16 = 49_152;
/// Default Media Remote TV TCP port.
pub const DEFAULT_MEDIA_REMOTE_PORT: u16 = 49_152;
/// Longest host text accepted, in characters.
pub const MAX_HOST_CHARS: usize = 253;
/// Longest URI accepted, in bytes.
pub const MAX_URI_BYTES: usize = 2048;
/// Longest path accepted, in characters.
pub const MAX_PATH_CHARS: usize = 256;
/// Longest device identifier accepted, in characters.
pub const MAX_DEVICE_ID_CHARS: usize = 64;
/// Longest bundle identifier accepted, in characters.
pub const MAX_BUNDLE_ID_CHARS: usize = 128;
/// Name suffixes a household resolver or mDNS hands out.
pub const ALLOWED_NAME_SUFFIXES: &[&str] = &[".local", ".lan", ".home.arpa", ".localdomain"];
/// Hostnames that name a cloud metadata service and are never a device.
pub const METADATA_HOSTNAMES: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "instance-data",
    "instance-data.ec2.internal",
];
/// Egress CIDRs a household of Apple TVs typically lives on.
///
/// All three are RFC 1918 private blocks, so a manifest built from these validates and still
/// cannot reach the public internet. A deployment should narrow them to its own subnet.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"];

/// Everything that can make a location unsafe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointError {
    /// The host text is empty.
    EmptyHost,
    /// The host text is longer than [`MAX_HOST_CHARS`].
    HostTooLong,
    /// The host contains a byte no hostname or address literal may contain.
    BadHostCharacter,
    /// The host names a public address.
    PublicAddress,
    /// The host is in a link-local range.
    LinkLocal,
    /// The host names a cloud metadata service.
    MetadataHost,
    /// The port is zero.
    PortZero,
    /// The device identifier is empty, too long or not one safe path segment.
    BadDeviceId,
    /// The bundle identifier is empty, too long or not reverse-DNS shaped.
    BadBundleId,
    /// The path is empty, too long, or carries a query, a fragment or whitespace.
    BadPath,
    /// The URI is not an absolute `http`/`https` URI this adapter may fetch.
    BadUri,
    /// The URI is longer than [`MAX_URI_BYTES`].
    UriTooLong,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyHost => f.write_str("host must not be empty"),
            Self::HostTooLong => write!(f, "host must be at most {MAX_HOST_CHARS} characters"),
            Self::BadHostCharacter => f.write_str("host contains a character no host may carry"),
            Self::PublicAddress => f.write_str("host is not a local address"),
            Self::LinkLocal => f.write_str("host is a link-local address"),
            Self::MetadataHost => f.write_str("host names a cloud metadata service"),
            Self::PortZero => f.write_str("port must not be zero"),
            Self::BadDeviceId => {
                f.write_str("device id must be one safe path segment of at most 64 characters")
            }
            Self::BadBundleId => write!(
                f,
                "bundle id must be a reverse-DNS name of at most {MAX_BUNDLE_ID_CHARS} characters"
            ),
            Self::BadPath => f.write_str("path must start with '/' and carry no query or fragment"),
            Self::BadUri => {
                f.write_str("uri must be an absolute http or https uri to a local host")
            }
            Self::UriTooLong => write!(f, "uri must be at most {MAX_URI_BYTES} bytes"),
        }
    }
}

/// Parses a dotted-quad IPv4 literal into its four octets.
#[must_use]
pub fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in text.split('.') {
        if count == 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        octets[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    if count == 4 {
        Some(octets)
    } else {
        None
    }
}

/// Classifies an IPv4 literal: `Ok(true)` for a local address, `Ok(false)` for a public one.
fn classify_ipv4(octets: [u8; 4]) -> Result<bool, EndpointError> {
    let [a, b, _, _] = octets;
    if a == 127 {
        return Ok(true);
    }
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return Ok(true);
    }
    if a == 169 && b == 254 {
        return Err(EndpointError::LinkLocal);
    }
    Ok(false)
}

/// Classifies an IPv6 literal, including the IPv4-mapped form.
fn classify_ipv6(text: &str) -> Result<bool, EndpointError> {
    let lower = text.to_ascii_lowercase();
    if lower == "::1" {
        return Ok(true);
    }
    if let Some(tail) = lower.strip_prefix("::ffff:") {
        return match parse_ipv4(tail) {
            Some(octets) => classify_ipv4(octets),
            None => Err(EndpointError::BadHostCharacter),
        };
    }
    if lower.starts_with("fc") || lower.starts_with("fd") {
        return Ok(true);
    }
    if lower.starts_with("fe80") {
        return Err(EndpointError::LinkLocal);
    }
    Ok(false)
}

/// Returns `true` when `host` is a local address or a local name.
///
/// This is [`validate_host`] as a predicate, for callers that only need the answer.
#[must_use]
pub fn is_lan_host(host: &str) -> bool {
    validate_host(host).is_ok()
}

/// Checks that `host` is a local address or a local name.
///
/// # Errors
///
/// [`EndpointError::EmptyHost`], [`EndpointError::HostTooLong`] or
/// [`EndpointError::BadHostCharacter`] for text that is not a host at all;
/// [`EndpointError::LinkLocal`] and [`EndpointError::MetadataHost`] for the two ranges that must
/// never be reached; and [`EndpointError::PublicAddress`] for anything else that is not local.
pub fn validate_host(host: &str) -> Result<(), EndpointError> {
    let host = host.trim();
    if host.is_empty() {
        return Err(EndpointError::EmptyHost);
    }
    if host.chars().count() > MAX_HOST_CHARS {
        return Err(EndpointError::HostTooLong);
    }

    // An IPv6 literal arrives bracketed in a URL and bare in a socket address.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.contains(':') {
        return match classify_ipv6(bare) {
            Ok(true) => Ok(()),
            Ok(false) => Err(EndpointError::PublicAddress),
            Err(err) => Err(err),
        };
    }

    if let Some(octets) = parse_ipv4(bare) {
        return match classify_ipv4(octets) {
            Ok(true) => Ok(()),
            Ok(false) => Err(EndpointError::PublicAddress),
            Err(err) => Err(err),
        };
    }

    if !bare
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(EndpointError::BadHostCharacter);
    }
    if bare.starts_with('.') || bare.ends_with('.') || bare.contains("..") {
        return Err(EndpointError::BadHostCharacter);
    }

    let lower = bare.to_ascii_lowercase();
    if METADATA_HOSTNAMES.contains(&lower.as_str()) {
        return Err(EndpointError::MetadataHost);
    }
    if !lower.contains('.') {
        return Ok(());
    }
    if ALLOWED_NAME_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return Ok(());
    }
    Err(EndpointError::PublicAddress)
}

/// Checks that `port` is a usable TCP port.
///
/// # Errors
///
/// [`EndpointError::PortZero`] for port zero, which is never a device.
pub fn validate_port(port: u16) -> Result<(), EndpointError> {
    if port == 0 {
        return Err(EndpointError::PortZero);
    }
    Ok(())
}

/// Checks that `id` is one safe path segment, so it can become a thing key.
///
/// # Errors
///
/// [`EndpointError::BadDeviceId`] when the text is empty, longer than [`MAX_DEVICE_ID_CHARS`],
/// is `.` or `..`, or carries a byte outside ASCII alphanumerics, `.`, `_` and `-`.
pub fn validate_device_id(id: &str) -> Result<(), EndpointError> {
    if id.is_empty() || id.chars().count() > MAX_DEVICE_ID_CHARS {
        return Err(EndpointError::BadDeviceId);
    }
    if id == "." || id == ".." {
        return Err(EndpointError::BadDeviceId);
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(EndpointError::BadDeviceId);
    }
    Ok(())
}

/// Checks that `bundle_id` looks like a reverse-DNS application identifier.
///
/// # Errors
///
/// [`EndpointError::BadBundleId`] when the text is empty, longer than [`MAX_BUNDLE_ID_CHARS`],
/// has an empty label, has no dot at all, or carries a byte outside ASCII alphanumerics, `.`,
/// `_` and `-`.
pub fn validate_bundle_id(bundle_id: &str) -> Result<(), EndpointError> {
    if bundle_id.is_empty() || bundle_id.chars().count() > MAX_BUNDLE_ID_CHARS {
        return Err(EndpointError::BadBundleId);
    }
    if !bundle_id.contains('.') {
        return Err(EndpointError::BadBundleId);
    }
    if !bundle_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(EndpointError::BadBundleId);
    }
    if bundle_id
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return Err(EndpointError::BadBundleId);
    }
    Ok(())
}

/// Checks that `path` is a plain request path.
///
/// # Errors
///
/// [`EndpointError::BadPath`] when it does not start with `/`, is longer than
/// [`MAX_PATH_CHARS`], or carries a query, a fragment, whitespace or a control character.
pub fn validate_path(path: &str) -> Result<(), EndpointError> {
    if !path.starts_with('/') || path.chars().count() > MAX_PATH_CHARS {
        return Err(EndpointError::BadPath);
    }
    if path
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '?' | '#' | '\\'))
    {
        return Err(EndpointError::BadPath);
    }
    if path.contains("//") {
        return Err(EndpointError::BadPath);
    }
    Ok(())
}

/// Wraps an IPv6 literal in brackets so it can appear in a URL authority.
#[must_use]
pub fn host_literal(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Builds the URL of one AirPlay endpoint from validated parts.
///
/// # Errors
///
/// Whatever [`validate_host`], [`validate_port`] and [`validate_path`] report.
pub fn airplay_url(host: &str, port: u16, path: &str) -> Result<String, EndpointError> {
    validate_host(host)?;
    validate_port(port)?;
    validate_path(path)?;
    Ok(format!("http://{}:{port}{path}", host_literal(host.trim())))
}

/// Builds the `host:port` text of one Companion Link endpoint from validated parts.
///
/// # Errors
///
/// Whatever [`validate_host`] and [`validate_port`] report.
pub fn companion_address(host: &str, port: u16) -> Result<String, EndpointError> {
    validate_host(host)?;
    validate_port(port)?;
    Ok(format!("{}:{port}", host_literal(host.trim())))
}

/// Checks that `uri` is an absolute `http`/`https` URI naming a local host.
///
/// # Errors
///
/// [`EndpointError::UriTooLong`] for an oversized URI, [`EndpointError::BadUri`] for anything
/// that is not an absolute `http`/`https` URI without userinfo, and whatever
/// [`validate_host`] reports for the host it names.
pub fn validate_http_uri(uri: &str) -> Result<(), EndpointError> {
    if uri.len() > MAX_URI_BYTES {
        return Err(EndpointError::UriTooLong);
    }
    if uri.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(EndpointError::BadUri);
    }

    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
        .ok_or(EndpointError::BadUri)?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(EndpointError::BadUri);
    }

    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']').ok_or(EndpointError::BadUri)?;
        (host.to_owned(), tail.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host.to_owned(), Some(port)),
            None => (authority.to_owned(), None),
        }
    };

    if host.is_empty() {
        return Err(EndpointError::BadUri);
    }
    validate_host(&host)?;

    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(EndpointError::BadUri);
        }
        let parsed = port.parse::<u32>().map_err(|_| EndpointError::BadUri)?;
        if parsed == 0 || parsed > 65_535 {
            return Err(EndpointError::BadUri);
        }
    }

    Ok(())
}

impl std::error::Error for EndpointError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addresses_and_names_are_accepted() {
        for host in [
            "127.0.0.1",
            "127.5.5.5",
            "10.0.0.4",
            "172.16.0.9",
            "172.31.255.254",
            "192.168.1.20",
            "::1",
            "[::1]",
            "fd00::1234",
            "FC00::1",
            "::ffff:192.168.1.20",
            "appletv",
            "living-room",
            "appletv.local",
            "appletv.lan",
            "appletv.home.arpa",
            "appletv.localdomain",
            "AppleTV.local",
        ] {
            assert!(validate_host(host).is_ok(), "{host} must be local");
            assert!(is_lan_host(host), "{host} must be local");
        }
    }

    #[test]
    fn public_and_link_local_addresses_are_refused() {
        for host in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "192.169.1.1",
            "2606:4700::1",
        ] {
            assert_eq!(
                validate_host(host),
                Err(EndpointError::PublicAddress),
                "{host}"
            );
        }
        for host in [
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "::ffff:169.254.169.254",
        ] {
            assert_eq!(validate_host(host), Err(EndpointError::LinkLocal), "{host}");
        }
    }

    #[test]
    fn metadata_hostnames_are_refused_before_the_suffix_rule() {
        for host in [
            "metadata",
            "metadata.google.internal",
            "instance-data",
            "instance-data.ec2.internal",
            "METADATA",
        ] {
            assert_eq!(
                validate_host(host),
                Err(EndpointError::MetadataHost),
                "{host}"
            );
        }
    }

    #[test]
    fn malformed_hosts_are_refused() {
        assert_eq!(validate_host(""), Err(EndpointError::EmptyHost));
        assert_eq!(validate_host("   "), Err(EndpointError::EmptyHost));
        assert_eq!(
            validate_host(&"a".repeat(MAX_HOST_CHARS + 1)),
            Err(EndpointError::HostTooLong)
        );
        for host in [
            "apple tv.local",
            "appletv.local/../x",
            "appletv..local",
            ".local",
            "appletv.local.",
            "http://appletv.local",
        ] {
            assert!(
                matches!(
                    validate_host(host),
                    Err(EndpointError::BadHostCharacter | EndpointError::PublicAddress)
                ),
                "{host:?}"
            );
        }
    }

    #[test]
    fn ipv4_parsing_is_strict() {
        assert_eq!(parse_ipv4("192.168.1.20"), Some([192, 168, 1, 20]));
        assert_eq!(parse_ipv4("0.0.0.0"), Some([0, 0, 0, 0]));
        for bad in [
            "",
            "1.2.3",
            "1.2.3.4.5",
            "1.2.3.256",
            "1.2.3.-4",
            "1.2.3.4a",
            "1..3.4",
            "1234.1.1.1",
        ] {
            assert_eq!(parse_ipv4(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn ports_device_ids_and_bundle_ids_are_validated() {
        assert!(validate_port(7000).is_ok());
        assert_eq!(validate_port(0), Err(EndpointError::PortZero));

        for id in ["AABBCCDDEEFF", "appletv-1", "aa:bb", "x"] {
            let expected = if id.contains(':') {
                Err(EndpointError::BadDeviceId)
            } else {
                Ok(())
            };
            assert_eq!(validate_device_id(id), expected, "{id}");
        }
        for bad in [
            "",
            ".",
            "..",
            "../etc",
            "a/b",
            "a b",
            "a\nb",
            &"a".repeat(MAX_DEVICE_ID_CHARS + 1),
        ] {
            assert_eq!(
                validate_device_id(bad),
                Err(EndpointError::BadDeviceId),
                "{bad:?}"
            );
        }

        for good in [
            "com.example.player",
            "com.example.app-1",
            "a.b",
            "com.example.app_x",
        ] {
            assert!(validate_bundle_id(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "player",
            "com..example",
            ".com.example",
            "com.example.",
            "com example.app",
            "com/example.app",
            &format!("com.{}", "a".repeat(70)),
            &"a".repeat(MAX_BUNDLE_ID_CHARS + 1),
        ] {
            assert_eq!(
                validate_bundle_id(bad),
                Err(EndpointError::BadBundleId),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn paths_are_plain_request_paths() {
        for good in ["/", "/info", "/play", "/scrub", "/rate", "/stop", "/a/b"] {
            assert!(validate_path(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "info",
            "/info?x=1",
            "/info#frag",
            "/a//b",
            "/a b",
            "/a\nb",
            "/a\\b",
            &format!("/{}", "a".repeat(MAX_PATH_CHARS)),
        ] {
            assert_eq!(validate_path(bad), Err(EndpointError::BadPath), "{bad:?}");
        }
    }

    #[test]
    fn urls_are_built_from_validated_parts() {
        assert_eq!(
            airplay_url("192.168.1.20", 7000, "/info").expect("url"),
            "http://192.168.1.20:7000/info"
        );
        assert_eq!(
            airplay_url("::1", 7000, "/info").expect("url"),
            "http://[::1]:7000/info"
        );
        assert_eq!(
            companion_address("appletv.local", 49_152).expect("address"),
            "appletv.local:49152"
        );
        assert_eq!(
            companion_address("fd00::1", 49_152).expect("address"),
            "[fd00::1]:49152"
        );
        assert!(airplay_url("8.8.8.8", 7000, "/info").is_err());
        assert!(airplay_url("192.168.1.20", 0, "/info").is_err());
        assert!(airplay_url("192.168.1.20", 7000, "info").is_err());
        assert!(companion_address("192.168.1.20", 0).is_err());
    }

    #[test]
    fn http_uris_must_name_a_local_host_without_userinfo() {
        for good in [
            "http://192.168.1.20:7000/info",
            "https://appletv.local/info",
            "http://appletv:7000",
            "http://[fd00::1]:7000/info",
            "http://192.168.1.20",
        ] {
            assert!(validate_http_uri(good).is_ok(), "{good}");
        }
        for bad in [
            "ftp://192.168.1.20/info",
            "192.168.1.20/info",
            "http://",
            "http://user:pass@192.168.1.20/info",
            "http://8.8.8.8/info",
            "http://169.254.169.254/latest",
            "http://192.168.1.20:0/info",
            "http://192.168.1.20:70000/info",
            "http://192.168.1.20:port/info",
            "http://192.168.1.20/info\n",
            "http://[fd00::1/info",
        ] {
            assert!(validate_http_uri(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            validate_http_uri(&format!(
                "http://192.168.1.20/{}",
                "a".repeat(MAX_URI_BYTES)
            )),
            Err(EndpointError::UriTooLong)
        );
    }

    #[test]
    fn errors_describe_themselves() {
        for error in [
            EndpointError::EmptyHost,
            EndpointError::HostTooLong,
            EndpointError::BadHostCharacter,
            EndpointError::PublicAddress,
            EndpointError::LinkLocal,
            EndpointError::MetadataHost,
            EndpointError::PortZero,
            EndpointError::BadDeviceId,
            EndpointError::BadBundleId,
            EndpointError::BadPath,
            EndpointError::BadUri,
            EndpointError::UriTooLong,
        ] {
            assert!(!error.to_string().is_empty(), "{error:?}");
        }
    }
}
