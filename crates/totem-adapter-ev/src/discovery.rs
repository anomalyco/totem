//! Pure LAN discovery surface: the fingerprints a passive discovery catalog can match, and the
//! TXT records this adapter can read from an announcement.
//!
//! # What is claimed, and why
//!
//! An OpenEVSE WiFi gateway advertises itself over mDNS/Bonjour as `_openevse._tcp` with the TXT
//! keys `type`, `version` and `id`, and its hostname defaults to `openevse-XXXX.local`. It also
//! advertises `_http._tcp`. Both claims come from the firmware's own announcements, observed with
//! `avahi-browse` and recorded in the project's issue tracker, and from a discovery tool the
//! project publishes.
//!
//! An OCPP 1.6J charge point claims **nothing**: OCPP has no discovery mechanism at all. A charge
//! point is configured with its central system's URL, so this adapter listens and waits. Claiming
//! an mDNS or SSDP fingerprint for OCPP would tell a host this adapter matches a device it cannot
//! possibly reach, so [`MDNS_SERVICE_TYPES`] and [`SSDP_SERVICE_TYPES`] name OpenEVSE only.
//!
//! The `_http._tcp` rule is weaker evidence than the `_openevse._tcp` rule: the service type is
//! verified, but keying on an instance name that starts with `openevse` is inferred from the
//! hostname convention rather than read off the wire. It is emitted as a separate rule so a host
//! can weight it differently, and it is the only rule in this module that is inferred.
//!
//! # Sources
//!
//! - OpenEVSE Finder, which browses `_openevse._tcp` and `_http._tcp` and documents the TXT keys
//!   and the `openevse-XXXX.local` hostname:
//!   <https://github.com/OpenEVSE/openevse_finder>
//! - An `avahi-browse` capture of the announcement, including the `type`, `version` and `id` TXT
//!   records: <https://github.com/OpenEVSE/openevse_esp32_firmware/issues/314>
//! - The same service type in an independent charger template:
//!   <https://github.com/evcc-io/evcc/blob/master/templates/definition/charger/openevse.yaml>
//! - RFC 6762 (mDNS) and RFC 6763 (DNS-SD service names):
//!   <https://www.rfc-editor.org/rfc/rfc6762>, <https://www.rfc-editor.org/rfc/rfc6763>

use std::collections::BTreeMap;
use std::fmt;

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-ev";

/// mDNS service types attributed to this adapter.
///
/// The trailing `.local` is included because that is how the service appears on the wire; the
/// discovery catalog normalizes it away when matching.
pub const MDNS_SERVICE_TYPES: &[&str] = &["_openevse._tcp.local"];

/// Weaker mDNS rules: a service type plus a required instance-name prefix.
///
/// Each entry is `(service type, instance prefix)`. See the module documentation for why these
/// are separated from [`MDNS_SERVICE_TYPES`].
pub const MDNS_INSTANCE_PREFIXES: &[(&str, &str)] = &[("_http._tcp", "openevse")];

/// SSDP service types attributed to this adapter.
///
/// Deliberately empty: no OpenEVSE or OCPP SSDP announcement could be confirmed from a public
/// source, so this adapter claims none rather than guessing.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

/// Everything that can go wrong reading an announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    /// The announcement carried no usable identity.
    MissingIdentity,
    /// The identity carried a byte that is not part of a safe identifier.
    UnsafeIdentity,
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingIdentity => f.write_str("the announcement carried no id"),
            Self::UnsafeIdentity => f.write_str("the announced id is not a safe identifier"),
        }
    }
}

impl std::error::Error for DiscoveryError {}

/// What an OpenEVSE announcement says about the unit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveredCharger {
    /// The unit's id, sanitized for display only.
    pub id: String,
    /// The hardware type, sanitized for display only.
    pub hardware_type: Option<String>,
    /// The firmware version, sanitized for display only.
    pub firmware_version: Option<String>,
}

fn clean(raw: &str, max: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|character| !character.is_control())
        .take(max)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Reads an OpenEVSE mDNS TXT record set.
///
/// The firmware publishes `type`, `version` and `id`; every other key is ignored.
///
/// # Errors
///
/// [`DiscoveryError::MissingIdentity`] when no `id` key is present, and
/// [`DiscoveryError::UnsafeIdentity`] when the id is not a safe identifier.
pub fn parse_txt(
    properties: &BTreeMap<String, String>,
) -> Result<DiscoveredCharger, DiscoveryError> {
    let id = properties
        .get("id")
        .ok_or(DiscoveryError::MissingIdentity)?;
    if id.is_empty() {
        return Err(DiscoveryError::MissingIdentity);
    }
    // The id is validated as it arrived: stripping control bytes first would let a hostile
    // announcement smuggle them past the check.
    if crate::net_policy::validate_identity(id).is_err() {
        return Err(DiscoveryError::UnsafeIdentity);
    }
    Ok(DiscoveredCharger {
        id: id.clone(),
        hardware_type: properties.get("type").and_then(|raw| clean(raw, 64)),
        firmware_version: properties.get("version").and_then(|raw| clean(raw, 32)),
    })
}

/// The declarative discovery catalog rules for this adapter, as JSON.
///
/// The shape matches `totem-adapter-discovery`'s `CatalogRule` exactly, so a host can feed the
/// string straight into `DiscoveryCatalog::extend_from_json`.
#[must_use]
pub fn catalog_rules_json() -> String {
    let mut rules: Vec<serde_json::Value> = MDNS_SERVICE_TYPES
        .iter()
        .map(|service_type| {
            serde_json::json!({
                "adapter_id": ADAPTER_ID,
                "rule_name": format!(
                    "mdns-{}",
                    service_type.trim_start_matches('_').split('.').next().unwrap_or("openevse")
                ),
                "display_name": "OpenEVSE / OCPP 1.6J EV charger",
                "third_party": false,
                "transport": "mdns",
                "service_type": service_type.trim_end_matches(".local"),
            })
        })
        .collect();

    for (service_type, prefix) in MDNS_INSTANCE_PREFIXES {
        rules.push(serde_json::json!({
            "adapter_id": ADAPTER_ID,
            "rule_name": format!(
                "mdns-{}-{}",
                service_type.trim_start_matches('_').split('.').next().unwrap_or("http"),
                prefix
            ),
            "display_name": "OpenEVSE / OCPP 1.6J EV charger",
            "third_party": false,
            "transport": "mdns",
            "service_type": *service_type,
            "instance_prefix": *prefix,
        }));
    }

    serde_json::Value::Array(rules).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn properties(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn reads_the_published_txt_records() {
        let charger = parse_txt(&properties(&[
            ("type", "openevse_huzzah32"),
            ("version", "4.1.1"),
            ("id", "246f28a6d220"),
        ]))
        .unwrap();
        assert_eq!(charger.id, "246f28a6d220");
        assert_eq!(charger.hardware_type.as_deref(), Some("openevse_huzzah32"));
        assert_eq!(charger.firmware_version.as_deref(), Some("4.1.1"));
    }

    #[test]
    fn refuses_an_announcement_without_a_usable_id() {
        assert_eq!(
            parse_txt(&properties(&[("type", "openevse")])),
            Err(DiscoveryError::MissingIdentity)
        );
        assert_eq!(
            parse_txt(&properties(&[("id", "bad id")])),
            Err(DiscoveryError::UnsafeIdentity)
        );
        assert_eq!(
            parse_txt(&properties(&[("id", "a\u{1b}b")])),
            Err(DiscoveryError::UnsafeIdentity)
        );
    }

    #[test]
    fn catalog_rules_match_the_discovery_rule_shape() {
        let json = catalog_rules_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let rules = parsed.as_array().expect("an array of rules");
        assert_eq!(
            rules.len(),
            MDNS_SERVICE_TYPES.len() + MDNS_INSTANCE_PREFIXES.len()
        );

        let strong = &rules[0];
        assert_eq!(strong["adapter_id"], serde_json::json!(ADAPTER_ID));
        assert_eq!(strong["transport"], serde_json::json!("mdns"));
        assert_eq!(strong["service_type"], serde_json::json!("_openevse._tcp"));
        assert_eq!(strong["third_party"], serde_json::json!(false));
        assert_eq!(strong["rule_name"], serde_json::json!("mdns-openevse"));

        let weak = &rules[1];
        assert_eq!(weak["service_type"], serde_json::json!("_http._tcp"));
        assert_eq!(weak["instance_prefix"], serde_json::json!("openevse"));
        assert_eq!(weak["rule_name"], serde_json::json!("mdns-http-openevse"));
    }

    #[test]
    fn no_ocpp_or_ssdp_fingerprint_is_claimed() {
        assert!(SSDP_SERVICE_TYPES.is_empty());
        assert_eq!(MDNS_SERVICE_TYPES, &["_openevse._tcp.local"]);
    }
}
