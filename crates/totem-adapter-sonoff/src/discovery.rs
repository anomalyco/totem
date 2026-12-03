//! Pure mDNS discovery surface for eWeLink / Sonoff LAN devices.
//!
//! Sonoff DIY devices announce themselves over mDNS as `_ewelink._tcp` on port 8081. The host's
//! discovery adapter owns the multicast listener; this module supplies the declarative catalog
//! rule that attributes the service to this adapter and a strict parser for the TXT records that
//! come with it, so a host can pre-fill a [`crate::SonoffConfig`] without trusting free-form
//! strings.
//!
//! # What is verified and what is inferred
//!
//! Verified: eWeLink DIY devices run a local HTTP service on port 8081 and publish the
//! `_ewelink._tcp` mDNS service (<https://developer.sonoff.com/#/developer-doc/diy-mode>).
//!
//! Inferred: the exact TXT key set varies by firmware. The keys read below (`id`, `type`,
//! `model`, `fwVersion`, `encrypt`) are treated as optional hints; an unknown key is ignored and
//! a malformed hint is dropped rather than echoed. No SSDP fingerprint is claimed because none
//! could be confirmed from a public source.
//!
//! # Sources
//!
//! - RFC 6762, *Multicast DNS*: <https://www.rfc-editor.org/rfc/rfc6762>
//! - RFC 6763, *DNS-Based Service Discovery*: <https://www.rfc-editor.org/rfc/rfc6763>
//! - eWeLink DIY mode: <https://developer.sonoff.com/#/developer-doc/diy-mode>

use std::fmt;

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-sonoff";

/// The eWeLink mDNS service type as it appears on the wire.
pub const MDNS_SERVICE_TYPE: &str = "_ewelink._tcp";

/// mDNS service types attributed to this adapter.
pub const MDNS_SERVICE_TYPES: &[&str] = &["_ewelink._tcp.local"];

/// SSDP service types attributed to this adapter.
///
/// Deliberately empty: no Sonoff/eWeLink SSDP announcement could be confirmed, so this adapter
/// claims none rather than guessing.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

/// Longest accepted TXT value, in bytes.
pub const MAX_TXT_VALUE_BYTES: usize = 64;

/// Everything that can go wrong decoding a discovery hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryError {
    /// A TXT record was not `key=value`.
    MalformedRecord,
    /// The service type was not `_ewelink._tcp`.
    WrongServiceType,
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedRecord => f.write_str("TXT record is not key=value"),
            Self::WrongServiceType => f.write_str("service type is not _ewelink._tcp"),
        }
    }
}

impl std::error::Error for DiscoveryError {}

/// The hints one eWeLink mDNS announcement carries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveredDevice {
    /// Device identifier (`id` TXT key), sanitized.
    pub device_id: Option<String>,
    /// Device type (`type` TXT key), sanitized.
    pub device_type: Option<String>,
    /// Model (`model` TXT key), sanitized.
    pub model: Option<String>,
    /// Firmware version (`fwVersion` TXT key), sanitized.
    pub firmware: Option<String>,
    /// Whether the device advertises sealed payloads.
    pub encrypted: bool,
}

/// Returns `true` when `service` names the eWeLink service, ignoring case, a trailing dot and a
/// trailing `.local`.
#[must_use]
pub fn matches_service_type(service: &str) -> bool {
    let normalized = service
        .trim()
        .trim_end_matches('.')
        .trim_end_matches(".local")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    normalized == MDNS_SERVICE_TYPE
}

/// Strips control characters and quotes, trims, and truncates to [`MAX_TXT_VALUE_BYTES`].
fn sanitize(value: &str) -> Option<String> {
    let filtered: String = value
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '"' && *ch != '\\')
        .take(MAX_TXT_VALUE_BYTES)
        .collect();
    let trimmed = filtered.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Keeps a device identifier to the characters eWeLink actually uses.
fn sanitize_id(value: &str) -> Option<String> {
    let sanitized = sanitize(value)?;
    let valid = sanitized
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    valid.then_some(sanitized)
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

fn apply(device: &mut DiscoveredDevice, key: &str, value: &str) {
    match key {
        "id" | "deviceid" => device.device_id = sanitize_id(value),
        "type" | "devicetype" => device.device_type = sanitize(value),
        "model" => device.model = sanitize(value),
        "fwversion" | "fw_version" | "version" => device.firmware = sanitize(value),
        "encrypt" | "encrypted" => {
            if let Some(encrypted) = parse_bool(value) {
                device.encrypted = encrypted;
            }
        }
        _ => {}
    }
}

/// Parses a slice of already-split TXT records (`"id=1000abc"`).
///
/// Records without `=` and records with an unknown key are ignored. `Err` is returned only when
/// the minimum `key=value` shape is violated, so a caller can decide to fail closed.
///
/// # Errors
///
/// [`DiscoveryError::MalformedRecord`] when a non-empty record has no `=`.
pub fn parse_txt_records(records: &[String]) -> Result<DiscoveredDevice, DiscoveryError> {
    let mut device = DiscoveredDevice::default();
    for record in records {
        if record.is_empty() {
            continue;
        }
        let (key, value) = record
            .split_once('=')
            .ok_or(DiscoveryError::MalformedRecord)?;
        apply(&mut device, &key.trim().to_ascii_lowercase(), value);
    }
    Ok(device)
}

/// Parses key/value TXT pairs as a host's mDNS library exposes them.
#[must_use]
pub fn parse_txt_pairs(pairs: &[(&str, &str)]) -> DiscoveredDevice {
    let mut device = DiscoveredDevice::default();
    for (key, value) in pairs {
        apply(&mut device, &key.trim().to_ascii_lowercase(), value);
    }
    device
}

/// Parses one announcement, checking the service type first.
///
/// # Errors
///
/// [`DiscoveryError::WrongServiceType`] when `service` is not eWeLink, and the error from
/// [`parse_txt_records`] otherwise.
pub fn parse_announcement(
    service: &str,
    records: &[String],
) -> Result<DiscoveredDevice, DiscoveryError> {
    if !matches_service_type(service) {
        return Err(DiscoveryError::WrongServiceType);
    }
    parse_txt_records(records)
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
                "rule_name": "mdns-ewelink",
                "display_name": "Sonoff LAN / eWeLink DIY",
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
    fn matches_the_ewelink_service_with_or_without_local() {
        assert!(matches_service_type("_ewelink._tcp"));
        assert!(matches_service_type("_ewelink._tcp.local"));
        assert!(matches_service_type("_ewelink._tcp.local."));
        assert!(matches_service_type("  _EWELINK._TCP.local  "));
        assert!(!matches_service_type("_ewelink._udp"));
        assert!(!matches_service_type("_tplink._tcp.local"));
        assert!(!matches_service_type("ewelink._tcp"));
    }

    #[test]
    fn parses_and_sanitizes_txt_records() {
        let records = vec![
            "id=1000a1b2c3".to_string(),
            "type=plug".to_string(),
            "model=SONOFF-POWR2".to_string(),
            "fwVersion=3.5.0".to_string(),
            "encrypt=true".to_string(),
            "unknown=ignored".to_string(),
        ];
        let device = parse_txt_records(&records).unwrap();
        assert_eq!(device.device_id.as_deref(), Some("1000a1b2c3"));
        assert_eq!(device.device_type.as_deref(), Some("plug"));
        assert_eq!(device.model.as_deref(), Some("SONOFF-POWR2"));
        assert_eq!(device.firmware.as_deref(), Some("3.5.0"));
        assert!(device.encrypted);
    }

    #[test]
    fn drops_hostile_hints_instead_of_echoing_them() {
        let hostile = "1000abc\"def\r\nghi";
        let device = parse_txt_pairs(&[("id", hostile)]);
        let id = device.device_id.expect("a sanitized id");
        assert_eq!(id, "1000abcdefghi");
        assert!(!id.contains('"'));
        assert!(!id.contains('\r'));
        assert!(!id.contains('\n'));

        let device = parse_txt_pairs(&[("type", "\u{0}\u{7}")]);
        assert!(device.device_type.is_none());

        let device = parse_txt_pairs(&[("encrypt", "perhaps")]);
        assert!(!device.encrypted);
    }

    #[test]
    fn rejects_malformed_and_foreign_announcements() {
        assert_eq!(
            parse_txt_records(&["broken".to_string()]),
            Err(DiscoveryError::MalformedRecord)
        );
        assert_eq!(
            parse_announcement("_tplink._tcp.local", &[]),
            Err(DiscoveryError::WrongServiceType)
        );
    }

    #[test]
    fn catalog_rule_matches_the_discovery_shape() {
        let json = catalog_rules_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let rules = parsed.as_array().expect("an array of rules");
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        assert_eq!(rule["adapter_id"], serde_json::json!(ADAPTER_ID));
        assert_eq!(rule["rule_name"], serde_json::json!("mdns-ewelink"));
        assert_eq!(rule["transport"], serde_json::json!("mdns"));
        assert_eq!(rule["service_type"], serde_json::json!("_ewelink._tcp"));
        assert_eq!(rule["third_party"], serde_json::json!(false));
    }

    #[test]
    fn no_ssdp_fingerprint_is_claimed() {
        assert!(SSDP_SERVICE_TYPES.is_empty());
    }
}
