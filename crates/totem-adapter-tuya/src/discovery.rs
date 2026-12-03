//! Pure LAN discovery surface: Tuya's UDP announcements, the solicitation packet, and the
//! declarative fingerprints a host's passive discovery catalog can match.
//!
//! # How Tuya devices announce themselves
//!
//! Tuya devices do not use mDNS or SSDP. They broadcast a small JSON document over UDP:
//!
//! | Port | Who | Payload |
//! | --- | --- | --- |
//! | 6666 | protocol 3.1 devices | plaintext JSON |
//! | 6667 | protocol 3.3 and later | the same JSON, encrypted with a published key |
//! | 7000 | protocol 3.5 devices | a reply to a solicitation, encrypted with the same key |
//!
//! The key is not a secret: it is the MD5 digest of a published constant string, which is why
//! [`discovery_key`] derives it here from [`DISCOVERY_KEY_SEED`] rather than embedding an opaque
//! blob. An announcement names the device (`gwId`), the product (`productKey`), the protocol
//! revision (`version`) and the address it believes it has (`ip`).
//!
//! A protocol 3.5 device may stay silent until a client solicits it: [`solicitation_packet`]
//! builds the `REQ_DEVINFO` frame carrying `{"from":"app","ip":"<your address>"}`, which a device
//! answers with a unicast announcement.
//!
//! # Passive fingerprints
//!
//! [`MDNS_SERVICE_TYPES`] and [`SSDP_SERVICE_TYPES`] are deliberately **empty**. No public source
//! this adapter was written against documents a Tuya device announcing an mDNS service type or an
//! SSDP notification, and claiming one would tell a host that this adapter matches a fingerprint
//! nobody has verified. [`catalog_rules_json`] therefore emits no rules; discovery for this
//! adapter is the UDP surface above, which [`crate::adapter::discover_tuya_devices`] listens on.
//!
//! # What is verified and what is inferred
//!
//! Verified: the three UDP ports, the announcement fields, the solicitation document and command,
//! and that the broadcast key is the MD5 digest of the published string
//! (<https://github.com/jasonacox/tinytuya/blob/master/PROTOCOL.md>,
//! <https://github.com/jasonacox/tinytuya/blob/master/tinytuya/scanner.py>).
//!
//! Inferred: that an encrypted announcement on port 6667 arrives either as a legacy frame, as a
//! protocol 3.5 frame, or as a bare AES-ECB blob. All three are accepted, because public
//! descriptions mention all three and this adapter refuses to guess which one a device uses.

use std::fmt;

use serde_json::Value;

use crate::aes::{self, AesError};
use crate::dps::sanitize_text;
use crate::frame::{self, FrameError};
use crate::md5;
use crate::net_policy;
use crate::session::{self, NegotiationIntegrity, SessionError, TuyaVersion};

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-tuya";

/// UDP port protocol 3.1 devices broadcast plaintext announcements on.
pub const PLAINTEXT_ANNOUNCEMENT_PORT: u16 = 6666;

/// UDP port later devices broadcast encrypted announcements on.
pub const ENCRYPTED_ANNOUNCEMENT_PORT: u16 = 6667;

/// UDP port a protocol 3.5 device answers a solicitation on.
pub const SOLICITATION_PORT: u16 = 7000;

/// Every UDP port an announcement can arrive on.
pub const ANNOUNCEMENT_PORTS: [u16; 2] = [PLAINTEXT_ANNOUNCEMENT_PORT, ENCRYPTED_ANNOUNCEMENT_PORT];

/// mDNS service types attributed to this adapter.
///
/// Empty on purpose: no Tuya mDNS announcement could be confirmed from a public source.
pub const MDNS_SERVICE_TYPES: &[&str] = &[];

/// SSDP service types attributed to this adapter.
///
/// Empty on purpose: no Tuya SSDP announcement could be confirmed from a public source.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

/// The published string whose MD5 digest keys every Tuya discovery broadcast.
///
/// This is a public constant, not a credential: it is the same for every device on every network.
pub const DISCOVERY_KEY_SEED: &str = "yGAdlopoPVldABfn";

/// The discovery broadcast key: the MD5 digest of [`DISCOVERY_KEY_SEED`].
#[must_use]
pub fn discovery_key() -> [u8; session::LOCAL_KEY_LEN] {
    md5::md5(DISCOVERY_KEY_SEED.as_bytes())
}

/// One device that announced itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveredDevice {
    /// The device identifier (`gwId`), sanitized for display only.
    pub device_id: Option<String>,
    /// The product key, sanitized for display only.
    pub product_key: Option<String>,
    /// The protocol revision the device reported, sanitized for display only.
    pub version: Option<String>,
    /// The address the device believes it has, sanitized for display only.
    pub address: Option<String>,
    /// Whether the announcement arrived encrypted.
    pub encrypted: bool,
}

/// Everything that can go wrong decoding an announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    /// The datagram was not JSON.
    NotJson {
        /// A sanitized description of the parse failure.
        message: String,
    },
    /// The document was JSON but not a device announcement.
    NotAnAnnouncement,
    /// The announcement was another client's solicitation, not a device.
    NotADevice,
    /// A framed announcement did not decode.
    Frame(FrameError),
    /// A framed announcement did not open.
    Session(SessionError),
    /// A bare encrypted blob did not decrypt.
    Aes(AesError),
    /// The solicitation address was not a usable IPv4 literal.
    BadAddress,
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson { message } => write!(f, "announcement is not JSON: {message}"),
            Self::NotAnAnnouncement => f.write_str("document names no device"),
            Self::NotADevice => f.write_str("document is another client's solicitation"),
            Self::Frame(err) => write!(f, "announcement framing failed: {err}"),
            Self::Session(err) => write!(f, "announcement did not open: {err}"),
            Self::Aes(err) => write!(f, "announcement did not decrypt: {err}"),
            Self::BadAddress => f.write_str("solicitation address is not an IPv4 literal"),
        }
    }
}

impl std::error::Error for DiscoveryError {}

impl From<FrameError> for DiscoveryError {
    fn from(err: FrameError) -> Self {
        Self::Frame(err)
    }
}

impl From<SessionError> for DiscoveryError {
    fn from(err: SessionError) -> Self {
        Self::Session(err)
    }
}

impl From<AesError> for DiscoveryError {
    fn from(err: AesError) -> Self {
        Self::Aes(err)
    }
}

fn text(document: &Value, key: &str) -> Option<String> {
    document
        .get(key)
        .and_then(Value::as_str)
        .map(sanitize_text)
        .filter(|value| !value.is_empty())
}

fn parse_document(bytes: &[u8], encrypted: bool) -> Result<DiscoveredDevice, DiscoveryError> {
    let document: Value = serde_json::from_slice(bytes).map_err(|err| DiscoveryError::NotJson {
        message: sanitize_text(&err.to_string()),
    })?;
    if !document.is_object() {
        return Err(DiscoveryError::NotAnAnnouncement);
    }
    if document.get("from").and_then(Value::as_str) == Some("app") {
        return Err(DiscoveryError::NotADevice);
    }

    let device_id = text(&document, "gwId")
        .or_else(|| text(&document, "devId"))
        .or_else(|| text(&document, "id"))
        .ok_or(DiscoveryError::NotAnAnnouncement)?;

    Ok(DiscoveredDevice {
        device_id: Some(device_id),
        product_key: text(&document, "productKey"),
        version: text(&document, "version"),
        address: text(&document, "ip"),
        encrypted,
    })
}

/// Decodes a plaintext announcement, as protocol 3.1 devices broadcast on port 6666.
///
/// # Errors
///
/// [`DiscoveryError::NotJson`], [`DiscoveryError::NotAnAnnouncement`] and
/// [`DiscoveryError::NotADevice`].
pub fn parse_announcement(datagram: &[u8]) -> Result<DiscoveredDevice, DiscoveryError> {
    parse_document(datagram, false)
}

/// Decodes an encrypted announcement, as later devices broadcast on port 6667.
///
/// Three wire forms are accepted, in this order: a legacy frame, a protocol 3.5 frame, and a bare
/// AES-ECB blob. All three are keyed with [`discovery_key`].
///
/// # Errors
///
/// [`DiscoveryError::Frame`], [`DiscoveryError::Session`], [`DiscoveryError::Aes`], plus whatever
/// [`parse_announcement`] reports for the decrypted document.
pub fn parse_encrypted_announcement(datagram: &[u8]) -> Result<DiscoveredDevice, DiscoveryError> {
    let key = discovery_key();

    match frame::peek_envelope(datagram) {
        Ok(Some(envelope)) => {
            let version = match envelope.kind {
                frame::FrameKind::Legacy => TuyaVersion::V33,
                frame::FrameKind::Modern => TuyaVersion::V35,
            };
            let opened = session::open_frame_with_key(version, &key, datagram, true)?;
            return parse_document(&opened.payload, true);
        }
        Ok(None) | Err(FrameError::BadPrefix { .. }) => {}
        Err(err) => return Err(DiscoveryError::Frame(err)),
    }

    let plaintext = aes::ecb_decrypt_padded(&key, datagram)?;
    parse_document(&plaintext, true)
}

/// Decodes an announcement in either form.
///
/// # Errors
///
/// Whatever [`parse_announcement`] or [`parse_encrypted_announcement`] reports.
pub fn parse_any_announcement(datagram: &[u8]) -> Result<DiscoveredDevice, DiscoveryError> {
    match parse_announcement(datagram) {
        Ok(device) => Ok(device),
        Err(DiscoveryError::NotJson { .. }) => parse_encrypted_announcement(datagram),
        Err(err) => Err(err),
    }
}

/// Builds the solicitation packet a protocol 3.5 device answers.
///
/// `local_ip` must be a canonical IPv4 literal: it is written into the document, so anything else
/// is refused rather than escaped. `iv` must be unique per packet; the shell draws it from the
/// operating system CSPRNG.
///
/// # Errors
///
/// [`DiscoveryError::BadAddress`] for an address that is not a canonical dotted quad, and
/// [`DiscoveryError::Session`] if the frame cannot be sealed.
pub fn solicitation_packet(
    local_ip: &str,
    sequence: u32,
    iv: &[u8; session::IV_LEN],
) -> Result<Vec<u8>, DiscoveryError> {
    let octets = net_policy::parse_ipv4_octets(local_ip).ok_or(DiscoveryError::BadAddress)?;
    let document = serde_json::json!({
        "from": "app",
        "ip": net_policy::format_ipv4_octets(octets),
    });
    let payload = serde_json::to_vec(&document).unwrap_or_else(|_| b"{}".to_vec());
    Ok(session::seal_negotiation(
        TuyaVersion::V35,
        &discovery_key(),
        sequence,
        frame::command::REQ_DEVINFO,
        &payload,
        Some(iv),
        NegotiationIntegrity::Crc32,
    )?)
}

/// The declarative discovery catalog rules for this adapter, as JSON.
///
/// The shape matches `totem-adapter-discovery`'s `CatalogRule` exactly, so a host can feed the
/// string straight into `DiscoveryCatalog::extend_from_json`. It is an empty array today, because
/// this adapter claims no mDNS or SSDP fingerprint (see the module documentation).
#[must_use]
pub fn catalog_rules_json() -> String {
    let rules: Vec<serde_json::Value> = MDNS_SERVICE_TYPES
        .iter()
        .map(|service_type| {
            serde_json::json!({
                "adapter_id": ADAPTER_ID,
                "rule_name": format!(
                    "mdns-{}",
                    service_type
                        .trim_start_matches('_')
                        .split('.')
                        .next()
                        .unwrap_or("tuya")
                ),
                "display_name": "Tuya local LAN",
                "third_party": false,
                "transport": "mdns",
                "service_type": service_type.trim_end_matches(".local"),
            })
        })
        .collect();
    serde_json::Value::Array(rules).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANNOUNCEMENT: &str =
        r#"{"ip":"192.168.0.20","gwId":"abc123","productKey":"key123","version":"3.3"}"#;

    #[test]
    fn the_discovery_key_is_the_published_digest() {
        let hex: String = discovery_key()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hex, "6c1ec8e2bb9bb59ab50b0daf649b410a");
        assert_eq!(discovery_key(), md5::md5(DISCOVERY_KEY_SEED.as_bytes()));
    }

    #[test]
    fn a_plaintext_announcement_is_decoded() {
        let device = parse_announcement(ANNOUNCEMENT.as_bytes()).unwrap();
        assert_eq!(device.device_id.as_deref(), Some("abc123"));
        assert_eq!(device.product_key.as_deref(), Some("key123"));
        assert_eq!(device.version.as_deref(), Some("3.3"));
        assert_eq!(device.address.as_deref(), Some("192.168.0.20"));
        assert!(!device.encrypted);
    }

    #[test]
    fn a_document_that_names_no_device_is_refused() {
        assert_eq!(
            parse_announcement(br#"{"ip":"192.168.0.20"}"#),
            Err(DiscoveryError::NotAnAnnouncement)
        );
        assert_eq!(
            parse_announcement(br#""just a string""#),
            Err(DiscoveryError::NotAnAnnouncement)
        );
        assert!(matches!(
            parse_announcement(b"not json"),
            Err(DiscoveryError::NotJson { .. })
        ));
    }

    #[test]
    fn another_clients_solicitation_is_not_a_device() {
        assert_eq!(
            parse_announcement(br#"{"from":"app","ip":"192.168.0.5"}"#),
            Err(DiscoveryError::NotADevice)
        );
    }

    #[test]
    fn device_supplied_strings_are_sanitized() {
        let device =
            parse_announcement(br#"{"gwId":"abc\n123","productKey":"k\u0000ey","version":"3.3"}"#)
                .unwrap();
        assert_eq!(device.device_id.as_deref(), Some("abc123"));
        assert_eq!(device.product_key.as_deref(), Some("key"));
    }

    #[test]
    fn a_bare_encrypted_blob_is_decoded() {
        let ciphertext = aes::ecb_encrypt_padded(&discovery_key(), ANNOUNCEMENT.as_bytes());
        let device = parse_encrypted_announcement(&ciphertext).unwrap();
        assert_eq!(device.device_id.as_deref(), Some("abc123"));
        assert!(device.encrypted);
    }

    #[test]
    fn a_legacy_framed_announcement_is_decoded() {
        let ciphertext = aes::ecb_encrypt_padded(&discovery_key(), ANNOUNCEMENT.as_bytes());
        let framed = frame::encode_legacy(
            1,
            frame::command::UDP_NEW,
            &ciphertext,
            None,
            frame::Integrity::Crc32,
        );
        let device = parse_encrypted_announcement(&framed).unwrap();
        assert_eq!(device.device_id.as_deref(), Some("abc123"));
        assert!(device.encrypted);
    }

    #[test]
    fn a_protocol_3_5_framed_announcement_is_decoded() {
        let iv = [7u8; session::IV_LEN];
        let body_len = session::IV_LEN + ANNOUNCEMENT.len() + aes::GCM_TAG_LEN;
        let aad = frame::modern_aad(1, frame::command::UDP_NEW, body_len);
        let (ciphertext, tag) =
            aes::gcm_seal(&discovery_key(), &iv, &aad, ANNOUNCEMENT.as_bytes()).unwrap();
        let mut body = iv.to_vec();
        body.extend_from_slice(&ciphertext);
        body.extend_from_slice(&tag);
        let framed = frame::encode_modern(1, frame::command::UDP_NEW, &body);

        let device = parse_encrypted_announcement(&framed).unwrap();
        assert_eq!(device.device_id.as_deref(), Some("abc123"));
        assert!(device.encrypted);
    }

    #[test]
    fn any_form_is_decoded_by_the_convenience_parser() {
        assert_eq!(
            parse_any_announcement(ANNOUNCEMENT.as_bytes())
                .unwrap()
                .device_id
                .as_deref(),
            Some("abc123")
        );
        let ciphertext = aes::ecb_encrypt_padded(&discovery_key(), ANNOUNCEMENT.as_bytes());
        assert!(parse_any_announcement(&ciphertext).unwrap().encrypted);
        assert!(parse_any_announcement(b"\x01\x02\x03").is_err());
    }

    #[test]
    fn a_solicitation_packet_opens_as_the_document_it_carries() {
        let iv = [3u8; session::IV_LEN];
        let packet = solicitation_packet("192.168.0.5", 1, &iv).unwrap();
        let opened =
            session::open_frame_with_key(TuyaVersion::V35, &discovery_key(), &packet, false)
                .unwrap();
        assert_eq!(opened.command, frame::command::REQ_DEVINFO);
        let document: Value = serde_json::from_slice(&opened.payload).unwrap();
        assert_eq!(document["from"], serde_json::json!("app"));
        assert_eq!(document["ip"], serde_json::json!("192.168.0.5"));
    }

    #[test]
    fn a_solicitation_address_must_be_a_canonical_dotted_quad() {
        let iv = [3u8; session::IV_LEN];
        assert_eq!(
            solicitation_packet("192.168.0.5:7000", 1, &iv),
            Err(DiscoveryError::BadAddress)
        );
        assert_eq!(
            solicitation_packet("not-an-address", 1, &iv),
            Err(DiscoveryError::BadAddress)
        );
        assert_eq!(
            solicitation_packet("192.168.0.05", 1, &iv),
            Err(DiscoveryError::BadAddress)
        );
    }

    #[test]
    fn no_passive_fingerprint_is_claimed() {
        assert!(MDNS_SERVICE_TYPES.is_empty());
        assert!(SSDP_SERVICE_TYPES.is_empty());
        assert_eq!(catalog_rules_json(), "[]");
    }

    #[test]
    fn the_announcement_ports_are_the_published_ones() {
        assert_eq!(PLAINTEXT_ANNOUNCEMENT_PORT, 6666);
        assert_eq!(ENCRYPTED_ANNOUNCEMENT_PORT, 6667);
        assert_eq!(SOLICITATION_PORT, 7000);
        assert_eq!(ANNOUNCEMENT_PORTS, [6666, 6667]);
    }
}
