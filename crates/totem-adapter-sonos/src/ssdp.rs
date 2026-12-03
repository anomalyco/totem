//! Pure SSDP: the discovery datagram this adapter sends, and the announcements it accepts.
//!
//! Sonos speakers announce themselves over SSDP (Simple Service Discovery Protocol,
//! <https://www.upnp.org/specs/arch/UPnP-arch-DeviceArchitecture-v1.1.pdf>) with the search
//! target `urn:schemas-upnp-org:device:ZonePlayer:1`, and every one of them serves its UPnP
//! endpoints on TCP port 1400. That pair — plus the `uuid:RINCON_…` USN prefix and the
//! `Linux UPnP/1.0 Sonos/…` `SERVER` string — is the fingerprint
//! [`FINGERPRINTS`](crate::ssdp::FINGERPRINTS) publishes for a discovery adapter.
//!
//! An announcement is only ever *read* here: the `LOCATION` header is validated by
//! [`crate::endpoint`], so a datagram claiming a public or link-local location is refused before
//! any socket is opened, and a USN that is not a `uuid:RINCON_…` value never becomes a speaker
//! identifier.
//!
//! # Example
//!
//! ```
//! use totem_adapter_sonos::ssdp;
//!
//! let datagram = ssdp::m_search_request(3);
//! assert!(datagram.starts_with("M-SEARCH * HTTP/1.1\r\n"));
//! assert!(datagram.contains("ST: urn:schemas-upnp-org:device:ZonePlayer:1"));
//!
//! let reply = b"HTTP/1.1 200 OK\r\n\
//!     CACHE-CONTROL: max-age=1800\r\n\
//!     LOCATION: http://192.168.1.10:1400/xml/device_description.xml\r\n\
//!     SERVER: Linux UPnP/1.0 Sonos/57.9-12345\r\n\
//!     ST: urn:schemas-upnp-org:device:ZonePlayer:1\r\n\
//!     USN: uuid:RINCON_ABC123::urn:schemas-upnp-org:device:ZonePlayer:1\r\n\r\n";
//!
//! let announcement = ssdp::parse_response(reply)?;
//! assert_eq!(announcement.speaker_id().as_deref(), Some("RINCON_ABC123"));
//! assert_eq!(announcement.speaker_location()?.port, 1400);
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_sdk::pure::AlgebraError;

use super::codec::validate_speaker_id;
use super::endpoint::{self, SpeakerLocation};

/// The SSDP search target every Sonos player answers to.
pub const ZONE_PLAYER_DEVICE_URN: &str = "urn:schemas-upnp-org:device:ZonePlayer:1";
/// The SSDP multicast group, as a host literal.
pub const SSDP_MULTICAST_HOST: &str = "239.255.255.250";
/// The SSDP multicast port.
pub const SSDP_MULTICAST_PORT: u16 = 1900;
/// Prefix of every Sonos `USN`: the speaker identifier follows it.
pub const SONOS_USN_PREFIX: &str = "uuid:RINCON_";
/// Prefix of the `SERVER` string Sonos firmware reports.
pub const SONOS_SERVER_PREFIX: &str = "Linux UPnP/1.0 Sonos/";
/// mDNS service types a Sonos household is expected to advertise.
///
/// Sonos discovery in the wild is SSDP; the mDNS names are listed for a discovery adapter that
/// probes both, and are **inferred rather than verified** against a live household.
pub const MDNS_SERVICE_TYPES: &[&str] = &["_sonos._tcp.local.", "_sonos._udp.local."];
/// Largest announcement this parser reads, in bytes.
pub const MAX_SSDP_BYTES: usize = 8192;
/// Longest header value copied out of an announcement, in bytes.
pub const MAX_HEADER_VALUE_BYTES: usize = 512;
/// Shortest and longest `MX` this adapter asks for, in seconds.
pub const MIN_MX_SECS: u8 = 1;
/// Longest `MX` this adapter asks for, in seconds.
pub const MAX_MX_SECS: u8 = 5;

/// The fingerprints a discovery adapter needs to recognise a Sonos speaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryFingerprints {
    /// SSDP search target.
    pub ssdp_search_target: &'static str,
    /// Prefix of the `USN` header.
    pub ssdp_usn_prefix: &'static str,
    /// Prefix of the `SERVER` header.
    pub ssdp_server_prefix: &'static str,
    /// TCP port the UPnP control and event endpoints listen on.
    pub control_port: u16,
    /// mDNS service types, when a discovery adapter probes mDNS as well.
    pub mdns_service_types: &'static [&'static str],
}

/// The fingerprints this crate publishes.
pub const FINGERPRINTS: DiscoveryFingerprints = DiscoveryFingerprints {
    ssdp_search_target: ZONE_PLAYER_DEVICE_URN,
    ssdp_usn_prefix: SONOS_USN_PREFIX,
    ssdp_server_prefix: SONOS_SERVER_PREFIX,
    control_port: endpoint::DEFAULT_SONOS_PORT,
    mdns_service_types: MDNS_SERVICE_TYPES,
};

/// One SSDP announcement, as values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpAnnouncement {
    /// The `LOCATION` header, exactly as advertised.
    pub location: String,
    /// The `USN` header.
    pub usn: String,
    /// The `ST` (or `NT`) header.
    pub search_target: String,
    /// The `SERVER` header, when present.
    pub server: Option<String>,
    /// `max-age` from `CACHE-CONTROL`, in seconds, when present.
    pub max_age_secs: Option<u64>,
    /// The household identifier from `X-RINCON-HOUSEHOLD`, when present.
    ///
    /// The header name is the one Sonos firmware is observed to send; a household that does not
    /// send it simply yields `None`.
    pub household_id: Option<String>,
}

impl SsdpAnnouncement {
    /// The validated speaker location this announcement points at.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the location is not a local `http://` URL.
    pub fn speaker_location(&self) -> Result<SpeakerLocation, AlgebraError> {
        endpoint::parse_location(&self.location)
    }

    /// The speaker identifier from the `USN`, when it is a safe `uuid:RINCON_…` value.
    #[must_use]
    pub fn speaker_id(&self) -> Option<String> {
        let rest = self.usn.strip_prefix("uuid:")?;
        let id = rest.split("::").next().unwrap_or(rest);
        if validate_speaker_id(id).is_ok() {
            Some(id.to_owned())
        } else {
            None
        }
    }

    /// Whether the `SERVER` header looks like Sonos firmware.
    #[must_use]
    pub fn looks_like_sonos(&self) -> bool {
        self.server
            .as_deref()
            .is_some_and(|server| server.starts_with(SONOS_SERVER_PREFIX))
    }
}

/// Builds the `M-SEARCH` datagram for the zone-player search target.
///
/// `mx_secs` is clamped into [`MIN_MX_SECS`]`..=`[`MAX_MX_SECS`], so a configuration cannot make
/// the adapter wait an arbitrary time for answers.
#[must_use]
pub fn m_search_request(mx_secs: u8) -> String {
    let mx = mx_secs.clamp(MIN_MX_SECS, MAX_MX_SECS);
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: {SSDP_MULTICAST_HOST}:{SSDP_MULTICAST_PORT}\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: {mx}\r\n\
         ST: {ZONE_PLAYER_DEVICE_URN}\r\n\r\n"
    )
}

/// Whether a search target names a Sonos zone player.
#[must_use]
pub fn is_zone_player(target: &str) -> bool {
    target.trim().eq_ignore_ascii_case(ZONE_PLAYER_DEVICE_URN)
}

/// Parses one SSDP announcement.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the datagram is over [`MAX_SSDP_BYTES`], is not UTF-8, is not a
/// `200 OK` response, lacks `LOCATION`, `USN` or a search target, or is not a zone-player
/// announcement at all.
pub fn parse_response(bytes: &[u8]) -> Result<SsdpAnnouncement, AlgebraError> {
    if bytes.len() > MAX_SSDP_BYTES {
        return Err(decode("ssdp datagram is over the size cap"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| decode("ssdp datagram is not UTF-8"))?;
    if !text.contains("\r\n\r\n") {
        return Err(decode("ssdp datagram has no header terminator"));
    }

    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| decode("ssdp datagram is empty"))?;
    if !status.to_ascii_uppercase().starts_with("HTTP/1.1 200") {
        return Err(decode("ssdp datagram is not a 200 response"));
    }

    let mut location: Option<String> = None;
    let mut usn: Option<String> = None;
    let mut search_target: Option<String> = None;
    let mut server: Option<String> = None;
    let mut max_age_secs: Option<u64> = None;
    let mut household_id: Option<String> = None;

    for line in lines {
        if line.trim().is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.len() > MAX_HEADER_VALUE_BYTES {
            return Err(decode("ssdp header value is over the length cap"));
        }
        match name.trim().to_ascii_uppercase().as_str() {
            "LOCATION" => location = Some(value.to_owned()),
            "USN" => usn = Some(value.to_owned()),
            "ST" | "NT" => search_target = Some(value.to_owned()),
            "SERVER" => server = Some(value.to_owned()),
            "CACHE-CONTROL" => max_age_secs = parse_max_age(value),
            "X-RINCON-HOUSEHOLD" if is_safe_token(value) => {
                household_id = Some(value.to_owned());
            }
            _ => {}
        }
    }

    let location = location.ok_or_else(|| decode("ssdp announcement has no LOCATION"))?;
    let usn = usn.ok_or_else(|| decode("ssdp announcement has no USN"))?;
    let search_target = search_target.ok_or_else(|| decode("ssdp announcement has no ST or NT"))?;
    if !is_zone_player(&search_target) {
        return Err(decode("ssdp announcement is not a zone player"));
    }

    Ok(SsdpAnnouncement {
        location,
        usn,
        search_target,
        server,
        max_age_secs,
        household_id,
    })
}

/// Reads `max-age=<n>` out of a `CACHE-CONTROL` value.
fn parse_max_age(value: &str) -> Option<u64> {
    let lower = value.to_ascii_lowercase();
    let rest = lower.split("max-age=").nth(1)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// Whether a header value is a bounded token safe to keep.
fn is_safe_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_HEADER_VALUE_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\n\
        CACHE-CONTROL: max-age=1800\r\n\
        EXT:\r\n\
        LOCATION: http://192.168.1.10:1400/xml/device_description.xml\r\n\
        SERVER: Linux UPnP/1.0 Sonos/57.9-12345\r\n\
        ST: urn:schemas-upnp-org:device:ZonePlayer:1\r\n\
        USN: uuid:RINCON_ABC123::urn:schemas-upnp-org:device:ZonePlayer:1\r\n\
        X-RINCON-HOUSEHOLD: Sonos_household1\r\n\r\n";

    #[test]
    fn a_zone_player_announcement_is_read() {
        let announcement = parse_response(REPLY).expect("announcement parses");
        assert_eq!(
            announcement.location,
            "http://192.168.1.10:1400/xml/device_description.xml"
        );
        assert_eq!(announcement.search_target, ZONE_PLAYER_DEVICE_URN);
        assert_eq!(announcement.max_age_secs, Some(1800));
        assert_eq!(
            announcement.household_id.as_deref(),
            Some("Sonos_household1")
        );
        assert!(announcement.looks_like_sonos());
        assert_eq!(announcement.speaker_id().as_deref(), Some("RINCON_ABC123"));

        let location = announcement.speaker_location().expect("location");
        assert_eq!(location.host, "192.168.1.10");
        assert_eq!(location.port, 1400);
        assert_eq!(location.path, "/xml/device_description.xml");
    }

    #[test]
    fn the_search_datagram_is_well_formed_and_bounded() {
        let datagram = m_search_request(3);
        assert!(datagram.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(datagram.contains("MAN: \"ssdp:discover\"\r\n"));
        assert!(datagram.contains("MX: 3\r\n"));
        assert!(datagram.contains(&format!(
            "HOST: {SSDP_MULTICAST_HOST}:{SSDP_MULTICAST_PORT}"
        )));
        assert!(datagram.contains(&format!("ST: {ZONE_PLAYER_DEVICE_URN}\r\n")));
        assert!(datagram.ends_with("\r\n\r\n"));
        assert!(m_search_request(0).contains("MX: 1\r\n"));
        assert!(m_search_request(200).contains("MX: 5\r\n"));
    }

    #[test]
    fn headers_are_matched_case_insensitively_and_nt_is_accepted() {
        let reply = b"HTTP/1.1 200 OK\r\n\
            location: http://kitchen.local:1400/xml/device_description.xml\r\n\
            usn: uuid:RINCON_X::urn:schemas-upnp-org:device:ZonePlayer:1\r\n\
            nt: urn:schemas-upnp-org:device:ZonePlayer:1\r\n\r\n";
        let announcement = parse_response(reply).expect("announcement parses");
        assert_eq!(announcement.speaker_id().as_deref(), Some("RINCON_X"));
        assert_eq!(announcement.server, None);
        assert!(!announcement.looks_like_sonos());
        assert_eq!(announcement.max_age_secs, None);
    }

    #[test]
    fn non_zone_player_and_malformed_datagrams_are_refused() {
        let other = b"HTTP/1.1 200 OK\r\n\
            LOCATION: http://192.168.1.10:80/desc.xml\r\n\
            USN: uuid:other::urn:schemas-upnp-org:device:MediaServer:1\r\n\
            ST: urn:schemas-upnp-org:device:MediaServer:1\r\n\r\n";
        assert!(parse_response(other).is_err());

        for bad in [
            &b""[..],
            &b"NOTIFY * HTTP/1.1\r\n\r\n"[..],
            &b"HTTP/1.1 500 Internal Server Error\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nUSN: uuid:RINCON_A::x\r\nST: urn:schemas-upnp-org:device:ZonePlayer:1\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10/x\r\nST: urn:schemas-upnp-org:device:ZonePlayer:1\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10/x\r\nUSN: uuid:RINCON_A::x\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10/x\r\nUSN: uuid:RINCON_A::x\r\nST: urn:schemas-upnp-org:device:ZonePlayer:1"[..],
        ] {
            assert!(parse_response(bad).is_err(), "{:?} must be refused", bad);
        }

        let oversized = format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_SSDP_BYTES)
        );
        assert!(parse_response(oversized.as_bytes()).is_err());
        let long_value = format!(
            "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10/{}\r\nUSN: uuid:RINCON_A::x\r\nST: {ZONE_PLAYER_DEVICE_URN}\r\n\r\n",
            "a".repeat(MAX_HEADER_VALUE_BYTES)
        );
        assert!(parse_response(long_value.as_bytes()).is_err());
        assert!(parse_response(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn a_hostile_usn_never_becomes_a_speaker_id() {
        for usn in [
            "uuid:../etc::urn:schemas-upnp-org:device:ZonePlayer:1",
            "uuid:a/b::x",
            "not-a-uuid",
            "uuid:",
        ] {
            let reply = format!(
                "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10:1400/x\r\nUSN: {usn}\r\nST: {ZONE_PLAYER_DEVICE_URN}\r\n\r\n"
            );
            let announcement = parse_response(reply.as_bytes()).expect("announcement parses");
            assert_eq!(announcement.speaker_id(), None, "{usn}");
        }
    }

    #[test]
    fn a_public_or_metadata_location_is_refused() {
        for location in [
            "http://8.8.8.8:1400/xml/device_description.xml",
            "http://169.254.169.254/latest/meta-data",
            "https://192.168.1.10:1400/xml",
            "file:///etc/passwd",
        ] {
            let reply = format!(
                "HTTP/1.1 200 OK\r\nLOCATION: {location}\r\nUSN: uuid:RINCON_A::x\r\nST: {ZONE_PLAYER_DEVICE_URN}\r\n\r\n"
            );
            let announcement = parse_response(reply.as_bytes()).expect("announcement parses");
            assert!(announcement.speaker_location().is_err(), "{location}");
        }
    }

    #[test]
    fn cache_control_and_household_values_are_parsed_defensively() {
        assert_eq!(parse_max_age("max-age=1800"), Some(1800));
        assert_eq!(parse_max_age("MAX-AGE=60, must-revalidate"), Some(60));
        assert_eq!(parse_max_age("no-cache"), None);
        assert_eq!(parse_max_age("max-age="), None);
        assert_eq!(parse_max_age("max-age=abc"), None);

        assert!(is_safe_token("Sonos_1-2.3"));
        assert!(!is_safe_token(""));
        assert!(!is_safe_token("has space"));
        assert!(!is_safe_token("has/slash"));
    }

    #[test]
    fn fingerprints_name_the_zone_player_surface() {
        assert_eq!(FINGERPRINTS.ssdp_search_target, ZONE_PLAYER_DEVICE_URN);
        assert_eq!(FINGERPRINTS.ssdp_usn_prefix, SONOS_USN_PREFIX);
        assert_eq!(FINGERPRINTS.ssdp_server_prefix, SONOS_SERVER_PREFIX);
        assert_eq!(FINGERPRINTS.control_port, 1400);
        assert!(FINGERPRINTS
            .mdns_service_types
            .contains(&"_sonos._tcp.local."));
        assert!(is_zone_player("urn:schemas-upnp-org:device:ZonePlayer:1"));
        assert!(is_zone_player(" URN:SCHEMAS-UPNP-ORG:DEVICE:ZONEPLAYER:1 "));
        assert!(!is_zone_player("urn:schemas-upnp-org:device:MediaServer:1"));
    }

    #[test]
    fn parsing_is_deterministic() {
        assert_eq!(
            parse_response(REPLY).expect("parses"),
            parse_response(REPLY).expect("parses")
        );
    }
}
