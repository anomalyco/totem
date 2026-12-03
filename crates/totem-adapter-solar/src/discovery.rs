//! Pure LAN discovery surface: the declarative fingerprints a host's passive discovery catalog
//! can match, and the reasoning behind each one.
//!
//! # No active probe
//!
//! None of the three dialects this adapter speaks can be probed actively:
//!
//! - an Enphase IQ Gateway announces itself over mDNS and needs no probe;
//! - a SunSpec Modbus TCP server is **passive** — SolarEdge's own technical note states that it
//!   "does not initiate a connection" and "waits for a client to connect" — so a broadcast finds
//!   nothing; and
//! - a DSMR P1 bridge is a serial-to-TCP converter with no discovery protocol at all, and is
//!   configured by address.
//!
//! Everything this adapter can therefore offer discovery is a fingerprint, and the only
//! fingerprints that are declared are ones a public source confirms.
//!
//! # What is verified and what is inferred
//!
//! Verified: an Enphase Envoy / IQ Gateway announces `_enphase-envoy._tcp.local`, with a TXT
//! record carrying `serialnum` and `protovers`. Two independent integrations and one observed
//! Zeroconf capture agree.
//!
//! Inferred, and therefore **not** declared as a rule: that a SolarEdge inverter announces
//! `_solaredge-modbus._tcp.local` with a `MODBUS_ID` TXT property. A single open-source client
//! documents it and no vendor document confirms it. It is exposed as
//! [`UNVERIFIED_MDNS_SERVICE_TYPES`] and [`unverified_catalog_rules_json`] so a host may opt in
//! deliberately, rather than being told this adapter matches a service it was never shown to.
//!
//! No SSDP fingerprint is claimed at all: no source could be found for any of the three dialects
//! announcing over SSDP/UPnP, so [`SSDP_SERVICE_TYPES`] is empty rather than guessed.
//!
//! # Sources
//!
//! - Observed Zeroconf announcement and TXT properties of an Envoy:
//!   <https://github.com/home-assistant/core/issues/110219>
//! - Independent mDNS participant using the same service type:
//!   <https://community.openhab.org/t/new-binding-enphase-envoy-solar-system-gateway/44449/101>
//! - The same service type in an unrelated template catalogue:
//!   <https://github.com/evcc-io/evcc/blob/master/templates/definition/meter/enphase.yaml>
//! - SolarEdge, *SunSpec Implementation Technical Note* (Modbus TCP is a passive server):
//!   <https://knowledge-center.solaredge.com/sites/kc/files/sunspec-implementation-technical-note.pdf>
//! - The single unverified `_solaredge-modbus._tcp.local` report:
//!   <https://docs.rs/solaredge-modbus/latest/source/src/discover.rs.html>

/// Adapter identifier used in discovery catalog rules.
pub const ADAPTER_ID: &str = "totem-adapter-solar";

/// mDNS service types this adapter claims, each confirmed by a public source.
///
/// The trailing `.local` is included because that is how the service appears on the wire; the
/// discovery catalog normalizes it away when matching.
pub const MDNS_SERVICE_TYPES: &[&str] = &["_enphase-envoy._tcp.local"];

/// SSDP service types this adapter claims.
///
/// Deliberately empty: no source could be found for an Envoy, a SunSpec server or a DSMR bridge
/// announcing over SSDP/UPnP, so this adapter claims none rather than guessing.
pub const SSDP_SERVICE_TYPES: &[&str] = &[];

/// mDNS service types reported by a single source and **not** confirmed by any vendor document.
///
/// A host that wants them must load [`unverified_catalog_rules_json`] explicitly; they are never
/// part of [`catalog_rules_json`].
pub const UNVERIFIED_MDNS_SERVICE_TYPES: &[&str] = &["_solaredge-modbus._tcp.local"];

/// MAC address prefixes reported to belong to Enphase hardware.
///
/// Offered as an operator hint only. It is not part of any catalog rule, because a MAC prefix is
/// neither necessary nor sufficient to identify a gateway and a wrong attribution would send a
/// host's probe at the wrong device.
pub const ENVOY_MAC_OUI_HINTS: &[&str] = &["00:1D:C0"];

/// Builds the rule name a service type produces, for example `mdns-enphase-envoy`.
fn rule_name(service_type: &str) -> String {
    let trimmed = service_type
        .trim_start_matches('_')
        .trim_end_matches(".local");
    format!("mdns-{}", trimmed.split('.').next().unwrap_or("solar"))
}

/// Builds catalog rules for a list of mDNS service types.
///
/// The shape matches `totem-adapter-discovery`'s `CatalogRule` exactly, so a host can feed the
/// string straight into `DiscoveryCatalog::extend_from_json`.
fn rules_for(service_types: &[&str]) -> String {
    let rules: Vec<serde_json::Value> = service_types
        .iter()
        .map(|service_type| {
            serde_json::json!({
                "adapter_id": ADAPTER_ID,
                "rule_name": rule_name(service_type),
                "display_name": "Local solar and energy meter",
                "third_party": false,
                "transport": "mdns",
                "service_type": service_type.trim_end_matches(".local"),
            })
        })
        .collect();
    serde_json::Value::Array(rules).to_string()
}

/// The declarative discovery catalog rules for this adapter, as JSON.
///
/// Only confirmed fingerprints appear here.
#[must_use]
pub fn catalog_rules_json() -> String {
    rules_for(MDNS_SERVICE_TYPES)
}

/// The unconfirmed catalog rules, as JSON, for a host that chooses to opt in.
#[must_use]
pub fn unverified_catalog_rules_json() -> String {
    rules_for(UNVERIFIED_MDNS_SERVICE_TYPES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_rules_match_the_discovery_rule_shape() {
        let json = catalog_rules_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let rules = parsed.as_array().expect("an array of rules");
        assert_eq!(rules.len(), MDNS_SERVICE_TYPES.len());

        let rule = &rules[0];
        assert_eq!(rule["adapter_id"], serde_json::json!(ADAPTER_ID));
        assert_eq!(rule["transport"], serde_json::json!("mdns"));
        assert_eq!(
            rule["service_type"],
            serde_json::json!("_enphase-envoy._tcp")
        );
        assert_eq!(rule["third_party"], serde_json::json!(false));
        assert_eq!(rule["rule_name"], serde_json::json!("mdns-enphase-envoy"));
        assert_eq!(
            rule["display_name"],
            serde_json::json!("Local solar and energy meter")
        );
    }

    #[test]
    fn unverified_rules_are_never_part_of_the_confirmed_ones() {
        let confirmed = catalog_rules_json();
        for service_type in UNVERIFIED_MDNS_SERVICE_TYPES {
            let trimmed = service_type.trim_end_matches(".local");
            assert!(
                !confirmed.contains(trimmed),
                "{trimmed} must not be a confirmed rule"
            );
        }
        let unverified = unverified_catalog_rules_json();
        assert!(unverified.contains("_solaredge-modbus._tcp"));
    }

    #[test]
    fn no_ssdp_fingerprint_is_claimed() {
        assert!(SSDP_SERVICE_TYPES.is_empty());
    }

    #[test]
    fn mac_hints_are_not_catalog_rules() {
        let confirmed = catalog_rules_json();
        for hint in ENVOY_MAC_OUI_HINTS {
            assert!(!confirmed.contains(hint));
        }
    }
}
