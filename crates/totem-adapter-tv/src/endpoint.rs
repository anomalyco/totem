//! Pure, SSRF-safe validation of every network location this adapter is willing to reach.
//!
//! A television is a device on the household's own network. Every URL, WebSocket target and UDP
//! destination this crate builds is therefore built from a *validated* host and a fixed path, and
//! the validation is deliberately narrow:
//!
//! - an IPv4 literal must be loopback or one of the three RFC 1918 private blocks
//!   (<https://www.rfc-editor.org/rfc/rfc1918>). Link-local `169.254.0.0/16` is **refused** even
//!   though it is "local", because that block is where cloud instance metadata lives;
//! - an IPv6 literal must be `::1` or a unique-local address (`fc00::/7`,
//!   <https://www.rfc-editor.org/rfc/rfc4193>);
//! - a name must be a single label (`livingroom`) or end in one of [`ALLOWED_NAME_SUFFIXES`], so a
//!   public DNS name — including the well-known metadata hostnames — can never be reached;
//! - a host may not carry userinfo, a path, a query, a fragment, whitespace or a control
//!   character, so a hostile string cannot become a different origin.
//!
//! Nothing here resolves a name or opens a socket: it is a function from text to a verdict, which
//! is what lets the same rule be unit-tested and replayed.
//!
//! # Ports
//!
//! The four dialects this adapter speaks each have a documented default port
//! ([`DEFAULT_WEBOS_PORT`], [`DEFAULT_TIZEN_PORT`], [`DEFAULT_BRAVIA_PORT`],
//! [`DEFAULT_ROKU_PORT`]) and, for the two WebSocket dialects, a secure counterpart
//! ([`DEFAULT_WEBOS_SECURE_PORT`], [`DEFAULT_TIZEN_SECURE_PORT`]).
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::endpoint;
//!
//! assert!(endpoint::is_lan_host("192.168.1.20"));
//! assert!(endpoint::is_lan_host("livingroom.local"));
//! assert!(!endpoint::is_lan_host("169.254.169.254"));
//! assert!(!endpoint::is_lan_host("tv.example.com"));
//!
//! let url = endpoint::http_url("192.168.1.20", endpoint::DEFAULT_ROKU_PORT, "/query/apps")?;
//! assert_eq!(url, "http://192.168.1.20:8060/query/apps");
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_sdk::pure::AlgebraError;

/// Plaintext port an LG webOS television serves its SSAP WebSocket on.
pub const DEFAULT_WEBOS_PORT: u16 = 3000;
/// TLS port an LG webOS television serves its SSAP WebSocket on.
pub const DEFAULT_WEBOS_SECURE_PORT: u16 = 3001;
/// Plaintext port a Samsung Tizen television serves its remote WebSocket on.
pub const DEFAULT_TIZEN_PORT: u16 = 8001;
/// TLS port a Samsung Tizen television serves its remote WebSocket on.
pub const DEFAULT_TIZEN_SECURE_PORT: u16 = 8002;
/// Port a Sony Bravia television serves its local JSON-RPC endpoints on.
pub const DEFAULT_BRAVIA_PORT: u16 = 80;
/// Port a Roku device serves the External Control Protocol on.
pub const DEFAULT_ROKU_PORT: u16 = 8060;

/// Longest host accepted, in bytes (the DNS maximum).
pub const MAX_HOST_BYTES: usize = 253;

/// Longest single DNS label accepted, in bytes.
pub const MAX_LABEL_BYTES: usize = 63;

/// Longest URI accepted, in bytes.
pub const MAX_URI_BYTES: usize = 2048;

/// Longest query string accepted, in bytes.
pub const MAX_QUERY_BYTES: usize = 1024;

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

/// The limited broadcast address a Wake-on-LAN magic packet is sent to by default.
///
/// It is a protocol constant, not a machine: it names "every host on this link"
/// (<https://www.rfc-editor.org/rfc/rfc919>).
pub const LIMITED_BROADCAST_HOST: &str = "255.255.255.255";

/// One validated television location, as advertised by a discovery record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvLocation {
    /// Validated host, without brackets or port.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Path, always starting with `/`.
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

/// Returns `true` when `host` is a destination a Wake-on-LAN magic packet may be sent to.
///
/// A magic packet is a link-layer broadcast, so the limited broadcast address is allowed here even
/// though it is not a host this adapter would ever open a connection to. Every other rule is the
/// same as [`is_lan_host`].
#[must_use]
pub fn is_wol_destination(host: &str) -> bool {
    host == LIMITED_BROADCAST_HOST || is_lan_host(host)
}

/// Validates a host, reporting why it was refused.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] naming the rule that was broken.
pub fn validate_host(host: &str) -> Result<(), AlgebraError> {
    classify(host).map(|_| ())
}

/// Validates a Wake-on-LAN destination.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the destination is neither the limited broadcast
/// address nor a local-network host.
pub fn validate_wol_destination(host: &str) -> Result<(), AlgebraError> {
    if is_wol_destination(host) {
        return Ok(());
    }
    classify(host).map(|_| ())
}

/// Validates a TCP or UDP port.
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

/// Validates one endpoint path.
///
/// A path may not carry a query, a fragment, `..`, a backslash, a percent escape or a control
/// character, so a path can never escape the television's own origin. A query is built separately
/// with [`encode_query_value`] and appended by [`http_url_with_query`] or
/// [`ws_url_with_query`].
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the path is empty, does not start with `/`, or
/// carries one of the forbidden forms.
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

/// Percent-encodes one query-string value.
///
/// Everything outside the unreserved set of <https://www.rfc-editor.org/rfc/rfc3986> section 2.3
/// is escaped, so a token, a base64 blob or an application name can never inject a `&`, a `=` or
/// a newline into the query this adapter builds.
#[must_use]
pub fn encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(*byte));
            }
            other => {
                out.push('%');
                out.push(hex_digit(other >> 4));
                out.push(hex_digit(other & 0x0f));
            }
        }
    }
    out
}

/// Builds one `name=value` query parameter from an already-decoded value.
#[must_use]
pub fn query_pair(name: &str, value: &str) -> String {
    format!("{}={}", encode_query_value(name), encode_query_value(value))
}

/// Validates a query string this adapter built itself.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the query is over [`MAX_QUERY_BYTES`], carries a
/// control character, a `#` or whitespace.
pub fn validate_query(query: &str) -> Result<(), AlgebraError> {
    if query.len() > MAX_QUERY_BYTES {
        return Err(unsupported("query string is over the length cap"));
    }
    if query
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '#')
    {
        return Err(unsupported(
            "query string must not contain whitespace, control characters or a fragment",
        ));
    }
    Ok(())
}

/// Builds the absolute `http://` URL of one endpoint on a validated host.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the host, port or path is refused.
pub fn http_url(host: &str, port: u16, path: &str) -> Result<String, AlgebraError> {
    validate_host(host)?;
    validate_port(port)?;
    validate_path(path)?;
    Ok(format!("http://{}:{port}{path}", bracket(host)))
}

/// Builds the absolute `http://` URL of one endpoint with a query string.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the host, port, path or query is refused.
pub fn http_url_with_query(
    host: &str,
    port: u16,
    path: &str,
    query: &str,
) -> Result<String, AlgebraError> {
    validate_query(query)?;
    let base = http_url(host, port, path)?;
    if query.is_empty() {
        return Ok(base);
    }
    Ok(format!("{base}?{query}"))
}

/// Builds the absolute `ws://` or `wss://` URL of one WebSocket endpoint on a validated host.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the host, port or path is refused.
pub fn ws_url(host: &str, port: u16, secure: bool, path: &str) -> Result<String, AlgebraError> {
    validate_host(host)?;
    validate_port(port)?;
    validate_path(path)?;
    let scheme = if secure { "wss" } else { "ws" };
    Ok(format!("{scheme}://{}:{port}{path}", bracket(host)))
}

/// Builds the absolute WebSocket URL of one endpoint with a query string.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the host, port, path or query is refused.
pub fn ws_url_with_query(
    host: &str,
    port: u16,
    secure: bool,
    path: &str,
    query: &str,
) -> Result<String, AlgebraError> {
    validate_query(query)?;
    let base = ws_url(host, port, secure, path)?;
    if query.is_empty() {
        return Ok(base);
    }
    Ok(format!("{base}?{query}"))
}

/// Parses an SSDP `LOCATION` header into a validated [`TvLocation`].
///
/// Only `http://` is accepted: a device that advertised an `https://` or `file://` location is
/// refused rather than followed.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the location is not an `http://` URL, carries
/// userinfo, names a host that is not local, or names a port or path this adapter refuses.
pub fn parse_location(location: &str, default_port: u16) -> Result<TvLocation, AlgebraError> {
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

    let (host, port) = split_authority(authority, default_port)?;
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

    Ok(TvLocation { host, port, path })
}

/// Wraps an IPv6 literal in brackets so it can appear in a URL authority.
#[must_use]
pub fn bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Splits `host[:port]`, honouring a bracketed IPv6 literal.
fn split_authority(authority: &str, default_port: u16) -> Result<(String, u16), AlgebraError> {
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
                    default_port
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
        None => Ok((authority.to_owned(), default_port)),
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

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'A' + (nibble - 10)),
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
            "192.168.1.20",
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
            LIMITED_BROADCAST_HOST,
            "172.32.0.1",
            "192.169.1.1",
            "2001:db8::1",
            "fe80::1",
            "tv.example.com",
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
            "livingroom",
            "livingroom.local",
            "livingroom.lan",
            "livingroom.home.arpa",
        ] {
            assert!(is_lan_host(host), "{host} must be local");
        }
        for host in [
            "",
            "-livingroom",
            "livingroom-",
            "living room",
            "livingroom.local.evil.example",
            "livingroom.local\nHost: evil",
            "user@livingroom.local",
            "livingroom.local/path",
            "livingroom.local?x=1",
            "livingroom%2elocal",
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
    fn urls_are_built_from_validated_parts() {
        assert_eq!(
            http_url("192.168.1.20", DEFAULT_ROKU_PORT, "/query/apps").expect("url"),
            "http://192.168.1.20:8060/query/apps"
        );
        assert_eq!(
            http_url("::1", DEFAULT_BRAVIA_PORT, "/sony/system").expect("ipv6 url"),
            "http://[::1]:80/sony/system"
        );
        assert_eq!(
            ws_url("192.168.1.20", DEFAULT_WEBOS_PORT, false, "/").expect("ws url"),
            "ws://192.168.1.20:3000/"
        );
        assert_eq!(
            ws_url(
                "192.168.1.20",
                DEFAULT_TIZEN_SECURE_PORT,
                true,
                "/api/v2/channels/samsung.remote.control"
            )
            .expect("wss url"),
            "wss://192.168.1.20:8002/api/v2/channels/samsung.remote.control"
        );
        assert!(http_url("8.8.8.8", 80, "/x").is_err());
        assert!(http_url("192.168.1.20", 0, "/x").is_err());
        assert!(ws_url("192.168.1.20", 8001, false, "/x?y=1").is_err());
    }

    #[test]
    fn endpoint_paths_cannot_escape_the_television_origin() {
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
        assert!(validate_path("/query/device-info").is_ok());
        assert!(validate_path("/sony/avContent").is_ok());
    }

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(encode_query_value("abcXYZ019-._~"), "abcXYZ019-._~");
        assert_eq!(encode_query_value("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(encode_query_value("Zm9v+g=="), "Zm9v%2Bg%3D%3D");
        assert_eq!(query_pair("name", "a b"), "name=a%20b");
        // A newline can never survive into a query string.
        assert!(!encode_query_value("a\r\nb").contains('\n'));
    }

    #[test]
    fn queries_are_bounded_and_cannot_carry_a_fragment() {
        assert!(validate_query("name=Totem&token=abc").is_ok());
        assert!(validate_query("").is_ok());
        assert!(validate_query("a=1#frag").is_err());
        assert!(validate_query("a=1 2").is_err());
        assert!(validate_query(&"a".repeat(MAX_QUERY_BYTES + 1)).is_err());
        assert_eq!(
            http_url_with_query("192.168.1.20", 8060, "/launch/12", "contentID=x%20y")
                .expect("url"),
            "http://192.168.1.20:8060/launch/12?contentID=x%20y"
        );
        assert_eq!(
            http_url_with_query("192.168.1.20", 8060, "/query/apps", "").expect("url"),
            "http://192.168.1.20:8060/query/apps"
        );
    }

    #[test]
    fn locations_parse_into_validated_parts() {
        let parsed = parse_location("http://192.168.1.20:8060/query/device-info", 8060)
            .expect("location parses");
        assert_eq!(parsed.host, "192.168.1.20");
        assert_eq!(parsed.port, 8060);
        assert_eq!(parsed.path, "/query/device-info");

        let defaulted = parse_location("http://livingroom.local/sony/system", DEFAULT_BRAVIA_PORT)
            .expect("location parses");
        assert_eq!(defaulted.port, DEFAULT_BRAVIA_PORT);

        for bad in [
            "https://192.168.1.20/xml",
            "file:///etc/passwd",
            "http://user@192.168.1.20/xml",
            "http://8.8.8.8/xml",
            "http://169.254.169.254/latest/meta-data",
            "http://192.168.1.20:0/xml",
            "http://192.168.1.20:99999/xml",
            "http://192.168.1.20/xml?x=1",
            "http://",
            "192.168.1.20:8060/xml",
            "http://192.168.1.20/xml\nHost: evil",
        ] {
            assert!(
                parse_location(bad, 8060).is_err(),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn a_magic_packet_destination_may_be_the_limited_broadcast_address() {
        assert!(is_wol_destination(LIMITED_BROADCAST_HOST));
        assert!(validate_wol_destination(LIMITED_BROADCAST_HOST).is_ok());
        assert!(is_wol_destination("192.168.1.255"));
        assert!(is_wol_destination("livingroom.local"));
        assert!(!is_wol_destination("8.8.8.8"));
        assert!(!is_wol_destination("169.254.169.254"));
        assert!(validate_wol_destination("8.8.8.8").is_err());
    }

    #[test]
    fn ipv6_authorities_must_be_bracketed() {
        assert!(parse_location("http://[::1]:8060/query/apps", 8060).is_ok());
        assert!(parse_location("http://::1:8060/query/apps", 8060).is_err());
        assert!(parse_location("http://[::1/query/apps", 8060).is_err());
        assert!(parse_location("http://[::1]junk/query/apps", 8060).is_err());
    }
}
