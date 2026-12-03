//! Pure LAN discovery surface: the Kasa UDP probe, its reply parser, and the declarative
//! fingerprints a host's passive discovery catalog can match.
//!
//! # Active probe
//!
//! Legacy Kasa devices answer a UDP datagram on port 9999 whose body is the XOR-encoded
//! `{"system":{"get_sysinfo":{}}}` document with **no** length header (see [`crate::xor`]). The
//! probe is broadcast to the local subnet and every device answers with its own sysinfo
//! document, so one datagram finds every legacy device on the segment.
//!
//! Newer devices (the SMART/Tapo range, and Kasa hardware on recent firmware) answer a different
//! probe on UDP port 20002 and name their transport in the reply. This adapter does **not**
//! implement that probe: the only public description found for it is a single reverse-engineering
//! report, its framing was not independently confirmed, and shipping an unverified binary format
//! would be worse than not shipping it. A host that wants those devices can still reach them by
//! address through [`crate::adapter`].
//!
//! # Passive fingerprints
//!
//! [`catalog_rules_json`] emits the declarative rules a `totem-adapter-discovery` catalog can
//! load verbatim, so a Kasa or Tapo device that announces itself over mDNS is attributed to this
//! adapter without any privileged hook.
//!
//! # What is verified and what is inferred
//!
//! Verified: the UDP 9999 probe document and its headerless framing
//! (<https://github.com/pascal-fb-martin/housekasa>,
//! <https://www.softscheck.com/en/blog/tp-link-reverse-engineering/>), and that TP-Link publishes
//! `_tplink._tcp.local` as the Bonjour service to reflect for its devices
//! (<https://community.tp-link.com/en/business/forum/topic/632856>).
//!
//! Inferred, and therefore treated as a hint rather than a contract: which device families
//! actually announce `_tplink._tcp.local`, and whether any Kasa or Tapo device announces itself
//! over SSDP/UPnP. No SSDP fingerprint is declared, because none could be confirmed; a host that
//! observes one should not be told this adapter matches it.

use std::fmt;

use crate::kasa::{self, KasaError};
use crate::xor::{self, XorError};

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-tplink";

/// UDP port the legacy Kasa discovery probe is sent to.
pub const KASA_DISCOVERY_PORT: u16 = 9999;

/// mDNS service types attributed to this adapter.
///
/// The trailing `.local` is included because that is how the service appears on the wire; the
/// discovery catalog normalizes it away when matching.
pub const MDNS_SERVICE_TYPES: &[&str] = &["_tplink._tcp.local"];

/// SSDP service types attributed to this adapter.
///
/// Deliberately empty: no Kasa or Tapo SSDP announcement could be confirmed from a public
/// source, so this adapter claims none rather than guessing.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

/// Everything that can go wrong decoding a discovery reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    /// The datagram was not a well-formed headerless Kasa frame.
    Frame(XorError),
    /// The decoded document was not a usable sysinfo reply.
    Document(KasaError),
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(err) => write!(f, "discovery datagram framing failed: {err}"),
            Self::Document(err) => write!(f, "discovery document unusable: {err}"),
        }
    }
}

impl std::error::Error for DiscoveryError {}

impl From<XorError> for DiscoveryError {
    fn from(err: XorError) -> Self {
        Self::Frame(err)
    }
}

impl From<KasaError> for DiscoveryError {
    fn from(err: KasaError) -> Self {
        Self::Document(err)
    }
}

/// One device that answered the Kasa discovery probe.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveredDevice {
    /// Model string, for example `HS110`.
    pub model: Option<String>,
    /// Stable device identifier, sanitized for display only.
    pub device_id: Option<String>,
    /// Alias, sanitized for display only.
    pub alias: Option<String>,
    /// Device type string, for example `IOT.SMARTPLUGSWITCH`.
    pub device_type: Option<String>,
    /// Number of child outlets, when the device is a strip.
    pub child_count: usize,
    /// Whether the device reports an energy meter.
    pub has_emeter: bool,
}

/// The bytes of the Kasa discovery probe: the XOR-encoded sysinfo request, no length header.
#[must_use]
pub fn kasa_discovery_probe() -> Vec<u8> {
    xor::encode_udp_datagram(kasa::get_sysinfo_request().as_bytes())
}

/// Decodes one discovery reply datagram.
///
/// # Errors
///
/// [`DiscoveryError::Frame`] when the datagram is larger than the frame cap, and
/// [`DiscoveryError::Document`] when the decoded body is not a usable sysinfo document.
pub fn parse_kasa_discovery_response(datagram: &[u8]) -> Result<DiscoveredDevice, DiscoveryError> {
    let plaintext = xor::decode_udp_datagram(datagram)?;
    let info = kasa::parse_sysinfo(&plaintext)?;
    let shape = kasa::detect_shape(&info);
    Ok(DiscoveredDevice {
        model: info.model,
        device_id: info.device_id,
        alias: info.alias,
        device_type: info.device_type,
        child_count: info.children.len(),
        has_emeter: shape.has_emeter,
    })
}

/// The declarative discovery catalog rules for this adapter, as JSON.
///
/// The shape matches `totem-adapter-discovery`'s `CatalogRule` exactly, so a host can feed the
/// string straight into `DiscoveryCatalog::extend_from_json`.
#[must_use]
pub fn catalog_rules_json() -> String {
    let rules: Vec<serde_json::Value> = MDNS_SERVICE_TYPES
        .iter()
        .map(|service_type| {
            serde_json::json!({
                "adapter_id": ADAPTER_ID,
                "rule_name": format!("mdns-{}", service_type.trim_start_matches('_').split('.').next().unwrap_or("tplink")),
                "display_name": "TP-Link Kasa / Tapo",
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

    #[test]
    fn probe_is_a_headerless_sysinfo_request() {
        let probe = kasa_discovery_probe();
        let decoded = xor::decode_udp_datagram(&probe).unwrap();
        assert_eq!(decoded, br#"{"system":{"get_sysinfo":{}}}"#);
        assert_eq!(probe.len(), br#"{"system":{"get_sysinfo":{}}}"#.len());
    }

    #[test]
    fn parses_a_discovery_reply() {
        let document = br#"{"system":{"get_sysinfo":{
            "deviceId":"8006ABCDEF","model":"HS300","type":"IOT.SMARTPLUGSWITCH",
            "alias":"Bench","feature":"ENE","err_code":0,
            "children":[{"id":"8006A1","state":1},{"id":"8006A2","state":0}]
        }}}"#;
        let datagram = xor::encode_udp_datagram(document);
        let device = parse_kasa_discovery_response(&datagram).unwrap();
        assert_eq!(device.model.as_deref(), Some("HS300"));
        assert_eq!(device.device_id.as_deref(), Some("8006ABCDEF"));
        assert_eq!(device.alias.as_deref(), Some("Bench"));
        assert_eq!(device.child_count, 2);
        assert!(device.has_emeter);
    }

    #[test]
    fn rejects_a_framed_or_unusable_reply() {
        // A TCP frame (with length header) is not a discovery datagram.
        let framed =
            xor::encode_tcp_frame(br#"{"system":{"get_sysinfo":{"err_code":0}}}"#).unwrap();
        let decoded = parse_kasa_discovery_response(&framed);
        assert!(matches!(
            decoded,
            Err(DiscoveryError::Document(KasaError::MissingField { .. }))
                | Err(DiscoveryError::Document(KasaError::Malformed { .. }))
        ));

        let oversized = vec![0u8; xor::MAX_FRAME_BYTES + 1];
        assert_eq!(
            parse_kasa_discovery_response(&oversized),
            Err(DiscoveryError::Frame(XorError::PlaintextTooLarge {
                len: xor::MAX_FRAME_BYTES + 1
            }))
        );
    }

    #[test]
    fn catalog_rules_match_the_discovery_rule_shape() {
        let json = catalog_rules_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let rules = parsed.as_array().expect("an array of rules");
        assert_eq!(rules.len(), MDNS_SERVICE_TYPES.len());
        let rule = &rules[0];
        assert_eq!(rule["adapter_id"], serde_json::json!(ADAPTER_ID));
        assert_eq!(rule["transport"], serde_json::json!("mdns"));
        assert_eq!(rule["service_type"], serde_json::json!("_tplink._tcp"));
        assert_eq!(rule["third_party"], serde_json::json!(false));
        assert_eq!(rule["rule_name"], serde_json::json!("mdns-tplink"));
    }

    #[test]
    fn no_ssdp_fingerprint_is_claimed() {
        assert!(SSDP_SERVICE_TYPES.is_empty());
    }
}
