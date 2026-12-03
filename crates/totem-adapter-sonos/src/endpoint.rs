//! Pure, SSRF-safe validation of the network locations this adapter is willing to talk to.
//!
//! A Sonos speaker is a device on the local network, reached over plaintext HTTP on port 1400.
//! Every URL this crate builds is therefore built from a *validated* host and a fixed path, and
//! the validation is deliberately narrow:
//!
//! - an IPv4 literal must be loopback or one of the three RFC 1918 private blocks
//!   (<https://www.rfc-editor.org/rfc/rfc1918>). Link-local `169.254.0.0/16` is **refused** even
//!   though it is "local", because that block is where cloud instance metadata lives;
//! - an IPv6 literal must be `::1` or a unique-local address (`fc00::/7`,
//!   <https://www.rfc-editor.org/rfc/rfc4193>);
//! - a name must be a single label (`kitchen`) or end in one of [`ALLOWED_NAME_SUFFIXES`], so a
//!   public DNS name — including the well-known metadata hostnames — can never be reached;
//! - a host may not carry userinfo, a path, a query, a fragment, whitespace or a control
//!   character, so a hostile string cannot become a different origin.
//!
//! Nothing here resolves a name or opens a socket: it is a function from text to a verdict, which
//! is what lets the same rule be unit-tested and replayed.
//!
//! # Example
//!
//! ```
//! use totem_adapter_sonos::endpoint;
//!
//! assert!(endpoint::is_lan_host("192.168.1.10"));
//! assert!(endpoint::is_lan_host("kitchen.local"));
//! assert!(!endpoint::is_lan_host("169.254.169.254"));
//! assert!(!endpoint::is_lan_host("speaker.example.com"));
//!
//! let url = endpoint::control_url("192.168.1.10", endpoint::DEFAULT_SONOS_PORT, "/MediaRenderer/AVTransport/Control")?;
//! assert_eq!(url, "http://192.168.1.10:1400/MediaRenderer/AVTransport/Control");
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_sdk::pure::AlgebraError;

/// TCP port a Sonos speaker serves its UPnP control and event endpoints on.
pub const DEFAULT_SONOS_PORT: u16 = 1400;

/// Longest host accepted, in bytes (the DNS maximum).
pub const MAX_HOST_BYTES: usize = 253;

/// Longest single DNS label accepted, in bytes.
pub const MAX_LABEL_BYTES: usize = 63;

/// Longest URI accepted, in bytes.
pub const MAX_URI_BYTES: usize = 2048;

/// Name suffixes a local-network host may end with.
///
/// `.local` is mDNS (<https://www.rfc-editor.org/rfc/rfc6762>), `.home.arpa` is the residential
/// special-use domain (<https://www.rfc-editor.org/rfc/rfc8375>), and `.lan` / `.localdomain`
/// are the two conventions consumer routers use for local DNS. Nothing else is local.
pub const ALLOWED_NAME_SUFFIXES: &[&str] = &[".local", ".lan", ".home.arpa", ".localdomain"];

/// Host names refused outright, whatever their shape.
///
/// A single-label name is otherwise allowed (it can only be resolved by a local resolver), so the
/// well-known metadata names are named explicitly rather than relying on the suffix rule alone.
pub const REFUSED_HOST_NAMES: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "instance-data",
    "instance-data.ec2.internal",
];

/// One validated speaker location, as advertised in an SSDP `LOCATION` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeakerLocation {
    /// Validated host, without brackets or port.
    pub host: String,
    /// TCP port, [`DEFAULT_SONOS_PORT`] when the location named none.
    pub port: u16,
    /// Path of the description document, always starting with `/`.
    pub path: String,
}

/// Returns `true` when `host` is a local-network host this adapter may talk to.
///
/// The check is textual and total: it never resolves anything. See the module documentation for
/// the rules.
#[must_use]
pub fn is_lan_host(host: &str) -> bool {
    classify(host).is_ok()
}

/// Validates a host, reporting why it was refused.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] naming the rule that was broken. The message never
/// echoes a long host verbatim beyond the length cap.
pub fn validate_host(host: &str) -> Result<(), AlgebraError> {
    classify(host).map(|_| ())
}

/// Validates a TCP port.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for port `0`, which cannot be dialled.
pub fn validate_port(port: u16) -> Result<(), AlgebraError> {
    if port == 0 {
        return Err(unsupported("port 0 cannot be dialled"));
    }
    Ok(())
}

/// Builds the absolute URL of one UPnP endpoint on a validated host.
///
/// The path must start with `/` and may not contain a query, a fragment, `..` or a control
/// character, so a path can never escape the speaker's own origin.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the host or port is refused, or the path is not a
/// plain absolute path.
pub fn control_url(host: &str, port: u16, path: &str) -> Result<String, AlgebraError> {
    validate_host(host)?;
    validate_port(port)?;
    validate_path(path)?;
    Ok(format!("http://{}:{port}{path}", bracket(host)))
}

/// Validates one endpoint path.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the path is empty, does not start with `/`, carries
/// a query, fragment, `..`, backslash, percent escape or control character.
pub fn validate_path(path: &str) -> Result<(), AlgebraError> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(unsupported("endpoint path must start with '/'"));
    }
    if path.starts_with("//") {
        return Err(unsupported("endpoint path must not be protocol-relative"));
    }
    for forbidden in ['?', '#', '\\', '%', '@', ';'] {
        if path.contains(forbidden) {
            return Err(unsupported(format!(
                "endpoint path must not contain '{forbidden}'"
            )));
        }
    }
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(unsupported(
            "endpoint path must not contain traversal segments",
        ));
    }
    if path.chars().any(char::is_control) {
        return Err(unsupported(
            "endpoint path must not contain control characters",
        ));
    }
    if path.len() > MAX_URI_BYTES {
        return Err(unsupported("endpoint path is over the length cap"));
    }
    Ok(())
}

/// Parses an SSDP `LOCATION` header into a validated [`SpeakerLocation`].
///
/// Only `http://` is accepted: a speaker that advertised an `https://` or `file://` location is
/// refused rather than followed.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the location is not an `http://` URL, carries
/// userinfo, or names a host that is not local.
pub fn parse_location(location: &str) -> Result<SpeakerLocation, AlgebraError> {
    if location.len() > MAX_URI_BYTES {
        return Err(unsupported("location is over the length cap"));
    }
    if location
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(unsupported(
            "location must not contain whitespace or control characters",
        ));
    }
    let rest = location
        .strip_prefix("http://")
        .ok_or_else(|| unsupported("location must be an http:// url"))?;

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(unsupported("location must name a host"));
    }
    if authority.contains('@') {
        return Err(unsupported("location must not carry userinfo"));
    }

    let (host, port) = split_authority(authority)?;
    validate_host(&host)?;

    let path = if authority_end == rest.len() {
        "/".to_owned()
    } else {
        let tail = &rest[authority_end..];
        if tail.starts_with('?') || tail.starts_with('#') {
            return Err(unsupported("location must not carry a query or fragment"));
        }
        tail.to_owned()
    };
    validate_path(&path)?;

    Ok(SpeakerLocation { host, port, path })
}

/// Validates an `http`/`https` URI this adapter is willing to hand to a speaker.
///
/// `extra_allowed_hosts` is host policy supplied by the shell (for example a media proxy the
/// deployment runs on a routable address); the pure core applies the same local-only rule to
/// everything else.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the URI is over the length cap, carries whitespace
/// or control characters, is not `http`/`https`, carries userinfo, or names a host that is
/// neither local nor explicitly allowed.
pub fn validate_http_uri(uri: &str, extra_allowed_hosts: &[String]) -> Result<(), AlgebraError> {
    if uri.is_empty() || uri.len() > MAX_URI_BYTES {
        return Err(unsupported("uri is empty or over the length cap"));
    }
    if uri.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(unsupported(
            "uri must not contain whitespace or control characters",
        ));
    }

    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
        .ok_or_else(|| unsupported("uri must be an http:// or https:// url"))?;

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(unsupported("uri must name a host"));
    }
    if authority.contains('@') {
        return Err(unsupported("uri must not carry userinfo"));
    }

    let (host, _port) = split_authority(authority)?;
    if is_lan_host(&host) {
        return Ok(());
    }
    let allowed = extra_allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host.as_str()));
    if allowed {
        return Ok(());
    }
    Err(unsupported(
        "uri host is neither a local-network host nor an explicitly allowed host",
    ))
}

/// Splits `host[:port]`, honouring a bracketed IPv6 literal.
fn split_authority(authority: &str) -> Result<(String, u16), AlgebraError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| unsupported("bracketed ipv6 host is not terminated"))?;
        let host = rest[..end].to_owned();
        let tail = &rest[end + 1..];
        let port = match tail.strip_prefix(':') {
            Some(port) => parse_port(port)?,
            None => {
                if tail.is_empty() {
                    DEFAULT_SONOS_PORT
                } else {
                    return Err(unsupported("unexpected text after a bracketed host"));
                }
            }
        };
        return Ok((host, port));
    }

    match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') {
                return Err(unsupported("an ipv6 host must be bracketed"));
            }
            Ok((host.to_owned(), parse_port(port)?))
        }
        None => Ok((authority.to_owned(), DEFAULT_SONOS_PORT)),
    }
}

/// Parses a decimal port.
fn parse_port(raw: &str) -> Result<u16, AlgebraError> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(unsupported("port must be a decimal number"));
    }
    let port: u32 = raw
        .parse()
        .map_err(|_| unsupported("port is out of range"))?;
    if port == 0 || port > u32::from(u16::MAX) {
        return Err(unsupported("port is out of range"));
    }
    Ok(port as u16)
}

/// Wraps an IPv6 literal in brackets so it can be pasted into a URL authority.
fn bracket(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// The whole host rule, as one function.
fn classify(host: &str) -> Result<(), AlgebraError> {
    if host.is_empty() {
        return Err(unsupported("host must not be empty"));
    }
    if host.len() > MAX_HOST_BYTES {
        return Err(unsupported("host is over the length cap"));
    }
    if host.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(unsupported(
            "host must not contain whitespace or control characters",
        ));
    }
    for forbidden in ['/', '\\', '?', '#', '@', '%', '[', ']'] {
        if host.contains(forbidden) {
            return Err(unsupported(format!("host must not contain '{forbidden}'")));
        }
    }

    let lower = host.to_ascii_lowercase();
    if REFUSED_HOST_NAMES.contains(&lower.as_str()) {
        return Err(unsupported("host is a refused metadata name"));
    }

    if let Some(octets) = parse_ipv4(host) {
        return if is_lan_ipv4(octets) {
            Ok(())
        } else {
            Err(unsupported(
                "ipv4 host is neither loopback nor an RFC 1918 private address",
            ))
        };
    }
    if host.contains(':') {
        return if is_lan_ipv6(host) {
            Ok(())
        } else {
            Err(unsupported(
                "ipv6 host is neither ::1 nor a unique-local address",
            ))
        };
    }

    classify_name(&lower)
}

/// The name half of the host rule.
fn classify_name(host: &str) -> Result<(), AlgebraError> {
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty() || label.len() > MAX_LABEL_BYTES {
            return Err(unsupported("host label is empty or over the length cap"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(unsupported("host label must not start or end with '-'"));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(unsupported(
                "host label may only contain ASCII alphanumerics and '-'",
            ));
        }
    }

    if labels.len() == 1 {
        // A single label can only be resolved by a local resolver, but a bare number is a
        // mangled address rather than a name, so it is refused.
        if host.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(unsupported("a single-label host must not be all digits"));
        }
        return Ok(());
    }

    if ALLOWED_NAME_SUFFIXES
        .iter()
        .any(|suffix| host.ends_with(suffix) && host.len() > suffix.len())
    {
        return Ok(());
    }
    Err(unsupported(
        "host name is neither a single label nor a local-network suffix",
    ))
}

/// Parses a dotted-quad IPv4 literal, refusing leading zeros so `010.1.1.1` cannot mean two
/// different addresses.
fn parse_ipv4(host: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = host.split('.');
    for slot in octets.iter_mut() {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

/// Loopback and the three RFC 1918 blocks, and nothing else.
fn is_lan_ipv4(octets: [u8; 4]) -> bool {
    match octets {
        [10, ..] => true,
        [172, second, ..] if (16..=31).contains(&second) => true,
        [192, 168, _, _] => true,
        [127, _, _, _] => true,
        _ => false,
    }
}

/// `::1` and `fc00::/7`, checked textually.
fn is_lan_ipv6(host: &str) -> bool {
    if host == "::1" {
        return true;
    }
    if !host
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() || byte == b':')
    {
        return false;
    }
    let groups: Vec<&str> = host.split(':').collect();
    if groups.len() < 3 || groups.len() > 8 {
        return false;
    }
    let first = groups[0];
    if first.len() != 4 {
        return false;
    }
    match u16::from_str_radix(first, 16) {
        Ok(value) => (0xfc00..=0xfdff).contains(&value),
        Err(_) => false,
    }
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_loopback_addresses_are_local() {
        for host in [
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "127.0.0.1",
            "::1",
            "fc00::1",
            "fd12:3456:789a::1",
        ] {
            assert!(is_lan_host(host), "{host} must be local");
        }
    }

    #[test]
    fn public_link_local_and_metadata_hosts_are_refused() {
        for host in [
            "8.8.8.8",
            "1.1.1.1",
            "169.254.169.254",
            "169.254.170.2",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "172.32.0.1",
            "192.169.1.1",
            "2001:db8::1",
            "fe80::1",
            "speaker.example.com",
            "metadata.google.internal",
            "metadata",
            "instance-data",
            "12345",
            "010.1.1.1",
        ] {
            assert!(!is_lan_host(host), "{host} must be refused");
            assert!(validate_host(host).is_err(), "{host} must be refused");
        }
    }

    #[test]
    fn local_names_are_accepted_and_hostile_shapes_are_not() {
        for host in [
            "kitchen",
            "kitchen.local",
            "kitchen.lan",
            "kitchen.home.arpa",
        ] {
            assert!(is_lan_host(host), "{host} must be local");
        }
        for host in [
            "",
            "-kitchen",
            "kitchen-",
            "kit chen",
            "kitchen.local.evil.example",
            "kitchen.local\nHost: evil",
            "user@kitchen.local",
            "kitchen.local/path",
            "kitchen.local?x=1",
            "kitchen%2elocal",
            "[::1]",
        ] {
            assert!(!is_lan_host(host), "{host:?} must be refused");
        }
        let long = "a".repeat(MAX_HOST_BYTES + 1);
        assert!(!is_lan_host(&long), "an over-long host is refused");
        let long_label = format!("{}.local", "a".repeat(MAX_LABEL_BYTES + 1));
        assert!(!is_lan_host(&long_label), "an over-long label is refused");
    }

    #[test]
    fn control_urls_are_built_from_validated_parts() {
        let url = control_url(
            "192.168.1.10",
            DEFAULT_SONOS_PORT,
            "/MediaRenderer/AVTransport/Control",
        )
        .expect("valid url");
        assert_eq!(
            url,
            "http://192.168.1.10:1400/MediaRenderer/AVTransport/Control"
        );
        assert_eq!(
            control_url("::1", 1400, "/x").expect("ipv6 url"),
            "http://[::1]:1400/x"
        );
        assert!(control_url("8.8.8.8", 1400, "/x").is_err());
        assert!(control_url("192.168.1.10", 0, "/x").is_err());
    }

    #[test]
    fn endpoint_paths_cannot_escape_the_speaker_origin() {
        for path in [
            "",
            "relative",
            "//evil.example/x",
            "/x?y=1",
            "/x#frag",
            "/../admin",
            "/x/../y",
            "/x\\y",
            "/x%2fy",
            "/x;y",
            "/x@evil",
            "/x\nHost: evil",
        ] {
            assert!(validate_path(path).is_err(), "{path:?} must be refused");
        }
        assert!(validate_path("/MediaRenderer/AVTransport/Control").is_ok());
    }

    #[test]
    fn locations_parse_into_validated_parts() {
        let parsed = parse_location("http://192.168.1.10:1400/xml/device_description.xml")
            .expect("location parses");
        assert_eq!(parsed.host, "192.168.1.10");
        assert_eq!(parsed.port, 1400);
        assert_eq!(parsed.path, "/xml/device_description.xml");

        let defaulted = parse_location("http://kitchen.local/xml/device_description.xml")
            .expect("location parses");
        assert_eq!(defaulted.port, DEFAULT_SONOS_PORT);

        for bad in [
            "https://192.168.1.10/xml",
            "file:///etc/passwd",
            "http://user@192.168.1.10/xml",
            "http://8.8.8.8/xml",
            "http://169.254.169.254/latest/meta-data",
            "http://192.168.1.10:0/xml",
            "http://192.168.1.10:99999/xml",
            "http://192.168.1.10/xml?x=1",
            "http://",
            "192.168.1.10:1400/xml",
            "http://192.168.1.10/xml\nHost: evil",
        ] {
            assert!(parse_location(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn http_uris_are_local_unless_a_host_is_explicitly_allowed() {
        assert!(validate_http_uri("http://192.168.1.10:8080/tts/1.wav", &[]).is_ok());
        assert!(validate_http_uri("https://kitchen.local/tts/1.wav", &[]).is_ok());
        assert!(validate_http_uri("http://[::1]:8080/tts.wav", &[]).is_ok());

        let allowed = vec!["tts.example.net".to_owned()];
        assert!(validate_http_uri("https://tts.example.net/a.wav", &allowed).is_ok());
        assert!(validate_http_uri("https://TTS.example.net/a.wav", &allowed).is_ok());
        assert!(validate_http_uri("https://other.example.net/a.wav", &allowed).is_err());

        for bad in [
            "",
            "ftp://192.168.1.10/a.wav",
            "x-rincon:RINCON_ABC",
            "http://8.8.8.8/a.wav",
            "http://169.254.169.254/a.wav",
            "http://user@192.168.1.10/a.wav",
            "http://192.168.1.10/a b.wav",
            "http://192.168.1.10/a.wav\n",
        ] {
            assert!(
                validate_http_uri(bad, &[]).is_err(),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn ipv6_authorities_must_be_bracketed() {
        assert!(parse_location("http://[::1]:1400/xml").is_ok());
        assert!(parse_location("http://::1:1400/xml").is_err());
        assert!(parse_location("http://[::1/xml").is_err());
        assert!(parse_location("http://[::1]junk/xml").is_err());
    }
}
