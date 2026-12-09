//! Clean-room SSDP / UPnP HTTP-over-UDP packet parser.
//!
//! Parses `NOTIFY * HTTP/1.1` (`ssdp:alive`, `ssdp:byebye`, `ssdp:update`) and
//! `HTTP/1.1 200 OK` M-SEARCH responses per UPnP Device Architecture 2.0.

use std::collections::BTreeMap;

use thiserror::Error;

/// SSDP notification lifecycle kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsdpNotificationKind {
    Alive,
    Byebye,
    Update,
    SearchResponse,
}

/// Parsed SSDP advertisement or M-SEARCH response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpMessage {
    pub kind: SsdpNotificationKind,
    /// `NT` (for NOTIFY) or `ST` (for 200 OK).
    pub service_type: String,
    /// Unique Service Name (`USN`).
    pub usn: String,
    /// Optional `LOCATION` URL pointing at the UPnP device description XML.
    pub location: Option<String>,
    /// Parsed `CACHE-CONTROL: max-age=<secs>` (defaults to 1800s if omitted).
    pub max_age_secs: u32,
    /// All normalized lowercase headers.
    pub headers: BTreeMap<String, String>,
}

/// Errors returned when parsing malformed SSDP packets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SsdpParseError {
    #[error("SSDP packet is not valid UTF-8")]
    InvalidUtf8,
    #[error("empty SSDP packet")]
    Empty,
    #[error("unsupported SSDP start line: '{0}'")]
    UnsupportedStartLine(String),
    #[error("missing required SSDP header '{0}'")]
    MissingHeader(&'static str),
}

/// Encodes a clean-room UPnP / SSDP `M-SEARCH * HTTP/1.1` discovery query packet.
pub fn encode_ssdp_msearch(search_target: &str, mx_secs: u8) -> Vec<u8> {
    let mx = mx_secs.clamp(1, 5);
    let st = search_target.trim();
    let target = if st.is_empty() { "ssdp:all" } else { st };
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: 239.255.255.250:1900\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: {mx}\r\n\
         ST: {target}\r\n\r\n"
    )
    .into_bytes()
}

/// Parses a raw SSDP UDP payload into an [`SsdpMessage`].
///
/// Outbound `M-SEARCH` queries return `Ok(None)`.
pub fn parse_ssdp_packet(packet: &[u8]) -> Result<Option<SsdpMessage>, SsdpParseError> {
    let text = std::str::from_utf8(packet).map_err(|_| SsdpParseError::InvalidUtf8)?;
    let mut lines = text.lines();
    let start_line = lines.next().ok_or(SsdpParseError::Empty)?.trim();

    if start_line.starts_with("M-SEARCH ") {
        return Ok(None);
    }

    let is_notify = start_line.starts_with("NOTIFY ");
    let is_response = start_line.starts_with("HTTP/1.1 200") || start_line.starts_with("HTTP/1.0 200");
    if !is_notify && !is_response {
        return Err(SsdpParseError::UnsupportedStartLine(start_line.to_string()));
    }

    let mut headers = BTreeMap::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let kind = if is_response {
        SsdpNotificationKind::SearchResponse
    } else {
        match headers.get("nts").map(String::as_str) {
            Some("ssdp:byebye") => SsdpNotificationKind::Byebye,
            Some("ssdp:update") => SsdpNotificationKind::Update,
            _ => SsdpNotificationKind::Alive,
        }
    };

    let service_type = headers
        .get("nt")
        .or_else(|| headers.get("st"))
        .cloned()
        .ok_or(SsdpParseError::MissingHeader("NT/ST"))?;

    let usn = headers
        .get("usn")
        .cloned()
        .ok_or(SsdpParseError::MissingHeader("USN"))?;

    let location = headers.get("location").cloned();
    let max_age_secs = headers
        .get("cache-control")
        .and_then(|cc| parse_max_age(cc))
        .unwrap_or(1800);

    Ok(Some(SsdpMessage {
        kind,
        service_type,
        usn,
        location,
        max_age_secs,
        headers,
    }))
}

fn parse_max_age(cache_control: &str) -> Option<u32> {
    for part in cache_control.split(',') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("max-age") {
                if let Ok(secs) = v.trim().parse::<u32>() {
                    return Some(secs);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssdp_notify_alive_and_byebye() {
        let alive = concat!(
            "NOTIFY * HTTP/1.1\r\n",
            "HOST: 239.255.255.250:1900\r\n",
            "CACHE-CONTROL: max-age=120\r\n",
            "LOCATION: http://192.168.1.50:80/description.xml\r\n",
            "NT: upnp:rootdevice\r\n",
            "NTS: ssdp:alive\r\n",
            "SERVER: Linux/3.14.0 UPnP/1.0 IpBridge/1.26.0\r\n",
            "hue-bridgeid: 001788FFFE100491\r\n",
            "USN: uuid:2f402f80-da50-11e1-9b23-001788100491::upnp:rootdevice\r\n\r\n"
        );
        let msg = parse_ssdp_packet(alive.as_bytes()).unwrap().unwrap();
        assert_eq!(msg.kind, SsdpNotificationKind::Alive);
        assert_eq!(msg.service_type, "upnp:rootdevice");
        assert_eq!(msg.max_age_secs, 120);
        assert_eq!(
            msg.location.as_deref(),
            Some("http://192.168.1.50:80/description.xml")
        );
        assert_eq!(
            msg.headers.get("hue-bridgeid").map(String::as_str),
            Some("001788FFFE100491")
        );

        let byebye = concat!(
            "NOTIFY * HTTP/1.1\r\n",
            "HOST: 239.255.255.250:1900\r\n",
            "NT: upnp:rootdevice\r\n",
            "NTS: ssdp:byebye\r\n",
            "USN: uuid:2f402f80-da50-11e1-9b23-001788100491::upnp:rootdevice\r\n\r\n"
        );
        let bye = parse_ssdp_packet(byebye.as_bytes()).unwrap().unwrap();
        assert_eq!(bye.kind, SsdpNotificationKind::Byebye);
    }

    #[test]
    fn encodes_ssdp_msearch_packet() {
        let packet = encode_ssdp_msearch("upnp:rootdevice", 2);
        let text = std::str::from_utf8(&packet).expect("utf-8");
        assert!(text.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(text.contains("HOST: 239.255.255.250:1900\r\n"));
        assert!(text.contains("MAN: \"ssdp:discover\"\r\n"));
        assert!(text.contains("MX: 2\r\n"));
        assert!(text.contains("ST: upnp:rootdevice\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
        assert_eq!(parse_ssdp_packet(&packet).expect("msearch ignored"), None);
    }
}
