//! Pure discovery: the mDNS and SSDP fingerprints that identify a television, and the parsing
//! that turns an announcement into a dialect.
//!
//! Nothing here opens a socket or resolves a name. The module owns three things:
//!
//! - [`FINGERPRINTS`]: the service types and search targets each dialect is known to advertise,
//!   so a discovery adapter can decide what to look for and what to look at;
//! - [`m_search_request`]: the exact bytes of an SSDP `M-SEARCH` datagram;
//! - [`parse_response`] and [`classify`]: the pure reading of an SSDP reply, which is what turns
//!   "something answered" into "an LG webOS television at this validated location".
//!
//! # Why the fingerprints are conservative
//!
//! Consumer televisions advertise overlapping, vendor-specific and sometimes undocumented
//! records. The tables below name only records that are widely published and that identify the
//! vendor rather than merely the presence of a media renderer — `_airplay._tcp.local` alone says
//! nothing about who made the device, so it appears as a *secondary* hint under more than one
//! dialect and is never sufficient on its own.
//!
//! # Example
//!
//! ```
//! use totem_adapter_tv::discovery;
//! use totem_adapter_tv::dialect::TvDialect;
//!
//! let datagram = discovery::m_search_request("roku:ecp", 2).expect("a datagram");
//! assert!(datagram.starts_with("M-SEARCH * HTTP/1.1\r\n"));
//!
//! let headers = vec![
//!     ("ST".to_owned(), "roku:ecp".to_owned()),
//!     ("LOCATION".to_owned(), "http://192.168.1.20:8060/".to_owned()),
//!     ("USN".to_owned(), "uuid:roku:ecp:00000000".to_owned()),
//! ];
//! let announcement = discovery::parse_response(&headers)
//!     .expect("the headers parse")
//!     .expect("an announcement");
//! assert_eq!(discovery::classify(&announcement), Some(TvDialect::Roku));
//! ```

use totem_adapter_sdk::pure::AlgebraError;

use super::dialect::TvDialect;
use super::endpoint;

/// SSDP multicast group, a fixed protocol address (<https://www.rfc-editor.org/rfc/rfc2616>).
pub const SSDP_MULTICAST_HOST: &str = "239.255.255.250";

/// SSDP multicast port.
pub const SSDP_MULTICAST_PORT: u16 = 1900;

/// Default `MX` an `M-SEARCH` advertises, in seconds.
pub const DEFAULT_MX_SECONDS: u8 = 2;

/// Largest `MX` accepted, in seconds.
pub const MAX_MX_SECONDS: u8 = 5;

/// Largest SSDP header block accepted, in bytes.
pub const MAX_HEADER_BYTES: usize = 8 * 1024;

/// Largest SSDP header value accepted, in bytes.
pub const MAX_HEADER_VALUE_BYTES: usize = 1024;

/// What one dialect is known to advertise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryFingerprint {
    /// Which dialect these records identify.
    pub dialect: TvDialect,
    /// mDNS service types that, on their own, identify the vendor.
    pub mdns_service_types: &'static [&'static str],
    /// mDNS service types that are consistent with the vendor but not sufficient on their own.
    pub mdns_secondary_service_types: &'static [&'static str],
    /// SSDP search targets that identify the vendor.
    pub ssdp_search_targets: &'static [&'static str],
    /// SSDP `USN` prefixes that identify the vendor.
    pub ssdp_usn_prefixes: &'static [&'static str],
}

/// The discovery records each dialect is known to advertise.
///
/// Every entry is a record published by the vendor or by the protocol the vendor implements; a
/// record this adapter could not attribute to a public source is left out rather than guessed at.
pub const FINGERPRINTS: &[DiscoveryFingerprint] = &[
    DiscoveryFingerprint {
        dialect: TvDialect::Webos,
        // LG's own SmartShare media service; the vendor-specific record.
        mdns_service_types: &["_lg-smartshare._tcp.local"],
        mdns_secondary_service_types: &["_airplay._tcp.local", "_raop._tcp.local"],
        // webOS advertises a DLNA MediaRenderer whose description names LG.
        ssdp_search_targets: &["urn:schemas-upnp-org:device:MediaRenderer:1"],
        ssdp_usn_prefixes: &["uuid:lg-", "uuid:LG-"],
    },
    DiscoveryFingerprint {
        dialect: TvDialect::Tizen,
        // Samsung's Multi-Screen Framework remote service.
        mdns_service_types: &["_samsungmsf._tcp.local"],
        mdns_secondary_service_types: &["_airplay._tcp.local", "_raop._tcp.local"],
        ssdp_search_targets: &[
            "urn:samsung.com:device:RemoteControlReceiver:1",
            "urn:samsung.com:device:MainTVServer2:1",
        ],
        ssdp_usn_prefixes: &["uuid:uuid:", "uuid:samsung-"],
    },
    DiscoveryFingerprint {
        dialect: TvDialect::Bravia,
        mdns_service_types: &[],
        mdns_secondary_service_types: &["_airplay._tcp.local", "_raop._tcp.local"],
        // Sony's Scalar Web API and IRCC services.
        ssdp_search_targets: &[
            "urn:schemas-sony-com:service:ScalarWebAPI:1",
            "urn:schemas-sony-com:service:IRCC:1",
            "urn:schemas-sony-com:service:VideoScreen:1",
        ],
        ssdp_usn_prefixes: &["uuid:sony-", "uuid:Sony-"],
    },
    DiscoveryFingerprint {
        dialect: TvDialect::Vidaa,
        // Hisense models have no vendor-specific mDNS record in the published captures; the
        // UPnP description carries the modelDescription block that names the MQTT port.
        mdns_service_types: &[],
        mdns_secondary_service_types: &[],
        ssdp_search_targets: &["urn:schemas-upnp-org:device:MediaRenderer:1"],
        ssdp_usn_prefixes: &["uuid:hisense-", "uuid:hisense"],
    },
    DiscoveryFingerprint {
        dialect: TvDialect::Roku,
        // Roku's remote-pairing service.
        mdns_service_types: &["_roku-remote._tcp.local"],
        mdns_secondary_service_types: &["_airplay._tcp.local"],
        // Roku's own External Control Protocol search target.
        ssdp_search_targets: &["roku:ecp"],
        ssdp_usn_prefixes: &["uuid:roku:ecp:"],
    },
];

/// Every mDNS service type any dialect is known to advertise, vendor-identifying first.
///
/// A discovery adapter can use this as the list of service types to browse.
#[must_use]
pub fn mdns_service_types() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for fingerprint in FINGERPRINTS {
        for service in fingerprint
            .mdns_service_types
            .iter()
            .chain(fingerprint.mdns_secondary_service_types.iter())
        {
            if !out.contains(service) {
                out.push(service);
            }
        }
    }
    out
}

/// Every SSDP search target any dialect is known to advertise.
#[must_use]
pub fn ssdp_search_targets() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for fingerprint in FINGERPRINTS {
        for target in fingerprint.ssdp_search_targets {
            if !out.contains(target) {
                out.push(target);
            }
        }
    }
    out
}

/// One SSDP announcement, as read from a reply's headers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SsdpAnnouncement {
    /// The `LOCATION` header, when the reply carried one.
    pub location: Option<String>,
    /// The `ST` header, lower-cased.
    pub search_target: String,
    /// The `USN` header, lower-cased.
    pub unique_service_name: String,
    /// The `SERVER` header, lower-cased, when the reply carried one.
    pub server: Option<String>,
    /// The `FRIENDLY-NAME` header, when the reply carried one.
    pub friendly_name: Option<String>,
}

/// Builds the exact bytes of an SSDP `M-SEARCH` datagram for one search target.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when `mx` is `0` or above [`MAX_MX_SECONDS`], or when the
/// search target is empty, over-long or carries a control character — none of which can appear in
/// a datagram header.
pub fn m_search_request(search_target: &str, mx: u8) -> Result<String, AlgebraError> {
    if mx == 0 || mx > MAX_MX_SECONDS {
        return Err(unsupported("mx must be between 1 and 5 seconds"));
    }
    if search_target.is_empty() || search_target.len() > MAX_HEADER_VALUE_BYTES {
        return Err(unsupported("search target is empty or over the length cap"));
    }
    if search_target.chars().any(char::is_control) {
        return Err(unsupported(
            "search target must not contain control characters",
        ));
    }
    Ok(format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: {SSDP_MULTICAST_HOST}:{SSDP_MULTICAST_PORT}\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: {mx}\r\n\
         ST: {search_target}\r\n\
         \r\n"
    ))
}

/// Reads one SSDP reply's headers into an [`SsdpAnnouncement`].
///
/// Header names are matched case-insensitively and quoted values are unquoted. A reply with no
/// `ST` header is not an announcement this adapter can classify, so it yields `None`.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the header block is over [`MAX_HEADER_BYTES`] or one value is
/// over [`MAX_HEADER_VALUE_BYTES`].
pub fn parse_response(
    headers: &[(String, String)],
) -> Result<Option<SsdpAnnouncement>, AlgebraError> {
    let mut total = 0usize;
    let mut announcement = SsdpAnnouncement::default();
    let mut saw_search_target = false;

    for (name, value) in headers {
        total += name.len() + value.len();
        if total > MAX_HEADER_BYTES {
            return Err(decode("ssdp header block is over the length cap"));
        }
        if value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(decode("ssdp header value is over the length cap"));
        }
        let value = unquote(value);
        match name.trim().to_ascii_lowercase().as_str() {
            "st" => {
                announcement.search_target = value.to_ascii_lowercase();
                saw_search_target = true;
            }
            "usn" => announcement.unique_service_name = value.to_ascii_lowercase(),
            "location" => announcement.location = Some(value.to_owned()),
            "server" => announcement.server = Some(value.to_ascii_lowercase()),
            "friendly-name" | "friendlyname" => announcement.friendly_name = Some(value.to_owned()),
            _ => {}
        }
    }

    if !saw_search_target {
        return Ok(None);
    }
    Ok(Some(announcement))
}

/// Decides which dialect one announcement identifies.
///
/// An announcement is classified only when a record identifies the vendor: a search target, or a
/// `USN` prefix, that appears in [`FINGERPRINTS`]. A generic media-renderer target with no vendor
/// `USN` prefix is deliberately **not** classified, because "something renders media" is not
/// "this is an LG television".
#[must_use]
pub fn classify(announcement: &SsdpAnnouncement) -> Option<TvDialect> {
    for fingerprint in FINGERPRINTS {
        let target_matches = fingerprint
            .ssdp_search_targets
            .iter()
            .any(|target| target.to_ascii_lowercase() == announcement.search_target);
        let usn_matches = !announcement.unique_service_name.is_empty()
            && fingerprint.ssdp_usn_prefixes.iter().any(|prefix| {
                announcement
                    .unique_service_name
                    .starts_with(&prefix.to_ascii_lowercase())
            });
        // A generic search target only counts when the USN names the vendor; a vendor search
        // target counts on its own.
        if usn_matches || (target_matches && !is_generic_target(&announcement.search_target)) {
            return Some(fingerprint.dialect);
        }
    }
    None
}

/// Decides which dialects one mDNS service type is consistent with.
///
/// A vendor-identifying service type yields exactly one dialect. A secondary hint yields every
/// dialect that lists it, which is the honest answer: the record says the device speaks AirPlay,
/// not who made it.
#[must_use]
pub fn classify_mdns_service(service_type: &str) -> Vec<TvDialect> {
    let normalized = normalize_service_type(service_type);
    let mut vendor: Vec<TvDialect> = Vec::new();
    let mut secondary: Vec<TvDialect> = Vec::new();
    for fingerprint in FINGERPRINTS {
        if fingerprint
            .mdns_service_types
            .iter()
            .any(|service| normalize_service_type(service) == normalized)
        {
            vendor.push(fingerprint.dialect);
        } else if fingerprint
            .mdns_secondary_service_types
            .iter()
            .any(|service| normalize_service_type(service) == normalized)
        {
            secondary.push(fingerprint.dialect);
        }
    }
    if vendor.is_empty() {
        secondary
    } else {
        vendor
    }
}

/// Whether one mDNS service type identifies a vendor on its own.
#[must_use]
pub fn is_vendor_service_type(service_type: &str) -> bool {
    let normalized = normalize_service_type(service_type);
    FINGERPRINTS.iter().any(|fingerprint| {
        fingerprint
            .mdns_service_types
            .iter()
            .any(|service| normalize_service_type(service) == normalized)
    })
}

/// Normalizes one mDNS service type: lower-cased, no trailing dot, no instance prefix.
///
/// `Living Room._airplay._tcp.local.` and `_airplay._tcp.local` normalize to the same value.
#[must_use]
pub fn normalize_service_type(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    // An instance name precedes the service type: `Name._service._proto.domain`.
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() > 3 && parts[1].starts_with('_') {
        parts[1..].join(".")
    } else {
        trimmed
    }
}

/// The validated location one announcement points at, when it points at a local host.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the announcement carries no `LOCATION`, or one the
/// pure validator refuses.
pub fn announcement_location(
    announcement: &SsdpAnnouncement,
    dialect: TvDialect,
) -> Result<endpoint::TvLocation, AlgebraError> {
    let location = announcement
        .location
        .as_deref()
        .ok_or_else(|| unsupported("announcement carries no location"))?;
    endpoint::parse_location(location, dialect.default_port())
}

/// Search targets that say nothing about the vendor.
fn is_generic_target(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "ssdp:all"
            | "upnp:rootdevice"
            | "urn:schemas-upnp-org:device:mediarenderer:1"
            | "urn:schemas-upnp-org:device:mediaserver:1"
            | "urn:schemas-upnp-org:device:internetgatewaydevice:1"
    )
}

fn unquote(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn every_dialect_has_a_fingerprint_and_the_tables_are_unique() {
        assert_eq!(FINGERPRINTS.len(), 5);
        for dialect in TvDialect::all() {
            assert!(
                FINGERPRINTS
                    .iter()
                    .any(|fingerprint| fingerprint.dialect == *dialect),
                "{dialect} must have a fingerprint"
            );
        }
        for fingerprint in FINGERPRINTS {
            assert!(
                !fingerprint.ssdp_search_targets.is_empty()
                    || !fingerprint.mdns_service_types.is_empty(),
                "{:?} must advertise something",
                fingerprint.dialect
            );
        }

        let targets = ssdp_search_targets();
        let mut seen: Vec<&str> = Vec::new();
        for target in &targets {
            assert!(!seen.contains(target), "{target} is listed twice");
            seen.push(target);
        }
        assert!(targets.contains(&"roku:ecp"));
        assert!(targets.contains(&"urn:schemas-sony-com:service:IRCC:1"));
        assert!(targets.contains(&"urn:samsung.com:device:RemoteControlReceiver:1"));
    }

    #[test]
    fn the_mdns_table_names_the_vendor_services_and_the_secondary_hints() {
        let services = mdns_service_types();
        assert!(services.contains(&"_samsungmsf._tcp.local"));
        assert!(services.contains(&"_roku-remote._tcp.local"));
        assert!(services.contains(&"_lg-smartshare._tcp.local"));
        assert!(services.contains(&"_airplay._tcp.local"));
        assert_eq!(services.len(), 5, "{services:?}");

        assert!(is_vendor_service_type("_roku-remote._tcp.local"));
        assert!(!is_vendor_service_type("_airplay._tcp.local"));
    }

    #[test]
    fn an_m_search_datagram_is_the_documented_bytes() {
        let datagram = m_search_request("roku:ecp", 2).expect("datagram");
        assert!(datagram.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(datagram.contains("HOST: 239.255.255.250:1900\r\n"));
        assert!(datagram.contains("MAN: \"ssdp:discover\"\r\n"));
        assert!(datagram.contains("MX: 2\r\n"));
        assert!(datagram.contains("ST: roku:ecp\r\n"));
        assert!(datagram.ends_with("\r\n\r\n"));

        assert!(m_search_request("roku:ecp", 0).is_err());
        assert!(m_search_request("roku:ecp", MAX_MX_SECONDS + 1).is_err());
        assert!(m_search_request("", 2).is_err());
        assert!(m_search_request("roku:ecp\r\nST: evil", 2).is_err());
        let long = "a".repeat(MAX_HEADER_VALUE_BYTES + 1);
        assert!(m_search_request(&long, 2).is_err());
    }

    #[test]
    fn a_reply_is_read_into_an_announcement() {
        let announcement = parse_response(&headers(&[
            ("ST", "roku:ecp"),
            ("USN", "uuid:roku:ecp:00000000"),
            ("LOCATION", "http://192.168.1.20:8060/"),
            ("SERVER", "Roku/9.4 UPnP/1.0"),
            ("FRIENDLY-NAME", "\"Living Room\""),
        ]))
        .expect("parses")
        .expect("an announcement");
        assert_eq!(announcement.search_target, "roku:ecp");
        assert_eq!(announcement.unique_service_name, "uuid:roku:ecp:00000000");
        assert_eq!(
            announcement.location.as_deref(),
            Some("http://192.168.1.20:8060/")
        );
        assert_eq!(announcement.server.as_deref(), Some("roku/9.4 upnp/1.0"));
        assert_eq!(announcement.friendly_name.as_deref(), Some("Living Room"));
    }

    #[test]
    fn header_names_are_case_insensitive_and_a_reply_without_st_is_not_an_announcement() {
        let announcement = parse_response(&headers(&[
            ("st", "roku:ecp"),
            ("location", "http://192.168.1.20:8060/"),
        ]))
        .expect("parses")
        .expect("an announcement");
        assert_eq!(announcement.search_target, "roku:ecp");

        assert_eq!(
            parse_response(&headers(&[("USN", "uuid:roku:ecp:1")])).expect("parses"),
            None
        );
        assert_eq!(parse_response(&[]).expect("parses"), None);
    }

    #[test]
    fn an_oversized_header_block_or_value_is_refused() {
        let huge_value = "a".repeat(MAX_HEADER_VALUE_BYTES + 1);
        let block = vec![("ST".to_owned(), huge_value)];
        assert!(parse_response(&block).is_err());

        let mut block: Vec<(String, String)> = Vec::new();
        for index in 0..64 {
            block.push((format!("X-{index}"), "a".repeat(MAX_HEADER_VALUE_BYTES / 2)));
        }
        assert!(parse_response(&block).is_err());
    }

    #[test]
    fn a_vendor_search_target_or_usn_classifies_and_a_generic_one_does_not() {
        let roku = parse_response(&headers(&[("ST", "roku:ecp"), ("USN", "uuid:roku:ecp:1")]))
            .expect("parses")
            .expect("announcement");
        assert_eq!(classify(&roku), Some(TvDialect::Roku));

        let sony = parse_response(&headers(&[
            ("ST", "urn:schemas-sony-com:service:IRCC:1"),
            ("USN", "uuid:00000000-0000-0000-0000-000000000000"),
        ]))
        .expect("parses")
        .expect("announcement");
        assert_eq!(classify(&sony), Some(TvDialect::Bravia));

        let samsung = parse_response(&headers(&[
            ("ST", "urn:samsung.com:device:RemoteControlReceiver:1"),
            ("USN", "uuid:00000000"),
        ]))
        .expect("parses")
        .expect("announcement");
        assert_eq!(classify(&samsung), Some(TvDialect::Tizen));

        let generic = parse_response(&headers(&[
            ("ST", "urn:schemas-upnp-org:device:MediaRenderer:1"),
            ("USN", "uuid:00000000-0000-0000-0000-000000000000"),
        ]))
        .expect("parses")
        .expect("announcement");
        assert_eq!(
            classify(&generic),
            None,
            "a generic renderer with no vendor USN is not a television this adapter can name"
        );

        let lg = parse_response(&headers(&[
            ("ST", "urn:schemas-upnp-org:device:MediaRenderer:1"),
            ("USN", "uuid:LG-00000000"),
        ]))
        .expect("parses")
        .expect("announcement");
        assert_eq!(
            classify(&lg),
            Some(TvDialect::Webos),
            "a vendor USN turns a generic target into an LG"
        );

        let nothing = parse_response(&headers(&[("ST", "ssdp:all")]))
            .expect("parses")
            .expect("announcement");
        assert_eq!(classify(&nothing), None);
    }

    #[test]
    fn an_mdns_service_type_classifies_vendor_first_and_hints_second() {
        assert_eq!(
            classify_mdns_service("_roku-remote._tcp.local"),
            vec![TvDialect::Roku]
        );
        assert_eq!(
            classify_mdns_service("_samsungmsf._tcp.local."),
            vec![TvDialect::Tizen]
        );
        assert_eq!(
            classify_mdns_service("Living Room._airplay._tcp.local"),
            vec![
                TvDialect::Webos,
                TvDialect::Tizen,
                TvDialect::Bravia,
                TvDialect::Roku
            ]
        );
        assert!(classify_mdns_service("_http._tcp.local").is_empty());
    }

    #[test]
    fn service_types_normalize_away_case_instance_and_trailing_dot() {
        assert_eq!(
            normalize_service_type("Living Room._Airplay._TCP.local."),
            "_airplay._tcp.local"
        );
        assert_eq!(
            normalize_service_type("_roku-remote._tcp.local"),
            "_roku-remote._tcp.local"
        );
        assert_eq!(
            normalize_service_type("  _Roku-Remote._TCP.LOCAL  "),
            "_roku-remote._tcp.local"
        );
    }

    #[test]
    fn an_announcement_location_is_validated_against_the_dialect_default_port() {
        let announcement = parse_response(&headers(&[
            ("ST", "roku:ecp"),
            ("LOCATION", "http://192.168.1.20/"),
        ]))
        .expect("parses")
        .expect("announcement");
        let location = announcement_location(&announcement, TvDialect::Roku).expect("location");
        assert_eq!(location.host, "192.168.1.20");
        assert_eq!(location.port, 8060);

        let hostile = parse_response(&headers(&[
            ("ST", "roku:ecp"),
            ("LOCATION", "http://169.254.169.254/latest"),
        ]))
        .expect("parses")
        .expect("announcement");
        assert!(announcement_location(&hostile, TvDialect::Roku).is_err());

        let no_location = SsdpAnnouncement {
            search_target: "roku:ecp".to_owned(),
            ..SsdpAnnouncement::default()
        };
        assert!(announcement_location(&no_location, TvDialect::Roku).is_err());
    }
}
