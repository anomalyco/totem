//! Declarative discovery fingerprints for the HVAC adapter.
//!
//! Totem's passive discovery catalog matches a device against declarative rules; this module
//! emits them so a newly seen controller can be attributed to this adapter without a privileged
//! hook. There is no active probe here: the Midea LAN and Venstar local APIs are reached by a
//! configured address, and this adapter does not broadcast to a subnet it was not given.
//!
//! # What is verified and what is inferred
//!
//! The service names below follow the vendors' own naming: Midea's local protocol is discussed
//! under the `_midea._tcp` service label, and Venstar's controller is marketed as ColorTouch and
//! Explorer. The exact TXT records are **not** claimed here. No Midea or Venstar SSDP
//! announcement could be confirmed from a public source, so no SSDP fingerprint is declared.
//! A host should treat both entries as hints and confirm the device by address before wiring it.
//!
//! Sources:
//!
//! - Midea LAN protocol project and its mDNS discussion:
//!   <https://github.com/midea-lan/midea-local>
//! - Venstar local API: <https://github.com/venstar/local-api>
//! - RFC 6762, mDNS service names: <https://www.rfc-editor.org/rfc/rfc6762>

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-hvac";

/// TCP port of the Midea LAN protocol.
pub const MIDEA_LAN_PORT: u16 = crate::net_policy::DEFAULT_MIDEA_PORT;

/// HTTP port of a Venstar controller.
pub const VENSTAR_HTTP_PORT: u16 = crate::net_policy::DEFAULT_VENSTAR_PORT;

/// mDNS service types attributed to this adapter.
pub const MDNS_SERVICE_TYPES: &[&str] = &["_midea._tcp.local", "_venstar._tcp.local"];

/// SSDP service types attributed to this adapter.
///
/// Deliberately empty: no Midea or Venstar SSDP announcement could be confirmed from a public
/// source, so this adapter claims none rather than guessing.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

fn display_name(service_type: &str) -> &'static str {
    if service_type.starts_with("_midea") {
        "Midea / MrCool / Carrier LAN air conditioner"
    } else {
        "Venstar ColorTouch / Explorer thermostat"
    }
}

/// Emits the declarative rules a discovery catalog can load verbatim.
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
                        .unwrap_or("hvac")
                ),
                "display_name": display_name(service_type),
                "third_party": false,
                "transport": "mdns",
                "service_type": service_type.trim_end_matches(".local"),
                "default_port": if service_type.starts_with("_midea") {
                    MIDEA_LAN_PORT
                } else {
                    VENSTAR_HTTP_PORT
                }
            })
        })
        .collect();
    serde_json::Value::Array(rules).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_rules_name_both_families() {
        let raw = catalog_rules_json();
        let rules: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let rules = rules.as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .all(|rule| rule["adapter_id"] == ADAPTER_ID && rule["third_party"] == false));
        assert!(rules
            .iter()
            .any(|rule| rule["service_type"] == "_midea._tcp"));
        assert!(rules
            .iter()
            .any(|rule| rule["service_type"] == "_venstar._tcp"));
    }

    #[test]
    fn no_ssdp_fingerprint_is_claimed() {
        assert!(SSDP_SERVICE_TYPES.is_empty());
    }

    #[test]
    fn ports_match_the_transports() {
        assert_eq!(MIDEA_LAN_PORT, 6444);
        assert_eq!(VENSTAR_HTTP_PORT, 80);
    }
}
