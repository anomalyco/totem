//! Declarative LAN discovery fingerprints for `totem-adapter-lifx`.
//!
//! [`totem-adapter-discovery`](https://github.com/anomalyco/totem) matches mDNS/DNS-SD and
//! SSDP/UPnP announcements against declarative rules that any adapter may ship. This module is
//! that declaration for LIFX, kept as data so the wiring step can hand it straight to
//! `DiscoveryCatalog::add_rule` or `DiscoveryCatalog::extend_from_json` without this crate
//! depending on the discovery adapter.
//!
//! # The authoritative fingerprint is the protocol itself
//!
//! LIFX devices are found by broadcasting a `GetService` frame to UDP port 56700 and collecting
//! the `StateService` replies — that is what [`crate::LifxAdapter`] does on every discovery
//! interval, and it works with no mDNS responder on the LAN at all. The mDNS rule below is a
//! convenience for passive discovery, not a requirement.
//!
//! # Verification status
//!
//! The mDNS service type `_lifx._udp` is the one LIFX devices are reported to advertise by
//! community tooling and is **not verified against a live device in this repository**. Treat it
//! as a hint: if a device does not appear through passive discovery, add its address with
//! [`LifxAdapterConfig::with_static_targets`](crate::LifxAdapterConfig::with_static_targets) or
//! rely on the UDP broadcast, which needs no announcement. LIFX devices are not known to answer
//! SSDP, so no SSDP rule is declared rather than declaring one that cannot match.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Adapter id the discovery catalog should attribute a LIFX match to.
pub const LIFX_ADAPTER_ID: &str = "totem-adapter-lifx";
/// Rule name of the mDNS fingerprint.
pub const LIFX_MDNS_RULE_NAME: &str = "mdns-lifx";
/// Human-readable name shown for a matched candidate.
pub const LIFX_DISPLAY_NAME: &str = "LIFX Light";
/// mDNS/DNS-SD service type LIFX devices are reported to advertise.
pub const LIFX_MDNS_SERVICE_TYPE: &str = "_lifx._udp";
/// UDP port every LIFX device listens on for LAN protocol messages.
///
/// Re-exported from [`crate::packet`] so the discovery declaration and the codec cannot drift.
pub use crate::packet::LIFX_UDP_PORT;

/// One declarative discovery rule, shaped like `totem-adapter-discovery`'s `CatalogRule`.
///
/// Field names and the `transport` spelling are chosen so the JSON form of this struct is
/// accepted by `DiscoveryCatalog::extend_from_json` unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifxDiscoveryRule {
    /// Adapter the match is attributed to.
    pub adapter_id: String,
    /// Rule name.
    pub rule_name: String,
    /// Human-readable name.
    pub display_name: String,
    /// Whether the rule belongs to a third-party adapter.
    pub third_party: bool,
    /// Discovery transport: `"mdns"` or `"ssdp"`.
    pub transport: String,
    /// Service type (mDNS) or `ST` (SSDP) to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_type: Option<String>,
    /// Optional case-insensitive instance-name prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_prefix: Option<String>,
    /// Required exact property matches.
    #[serde(default)]
    pub properties_equals: BTreeMap<String, String>,
    /// Required substring property matches.
    #[serde(default)]
    pub properties_contains: BTreeMap<String, String>,
}

impl LifxDiscoveryRule {
    /// Serializes this rule as the JSON `DiscoveryCatalog::extend_from_json` expects.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "[]".to_string())
    }
}

/// Every discovery rule this adapter ships.
pub fn lifx_discovery_rules() -> Vec<LifxDiscoveryRule> {
    vec![LifxDiscoveryRule {
        adapter_id: LIFX_ADAPTER_ID.to_string(),
        rule_name: LIFX_MDNS_RULE_NAME.to_string(),
        display_name: LIFX_DISPLAY_NAME.to_string(),
        third_party: false,
        transport: "mdns".to_string(),
        service_type: Some(LIFX_MDNS_SERVICE_TYPE.to_string()),
        instance_prefix: None,
        properties_equals: BTreeMap::new(),
        properties_contains: BTreeMap::new(),
    }]
}

/// The rules as a JSON array, ready for `DiscoveryCatalog::extend_from_json`.
pub fn lifx_discovery_rules_json() -> String {
    serde_json::to_string(&lifx_discovery_rules()).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ships_exactly_one_mdns_rule() {
        let rules = lifx_discovery_rules();
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        assert_eq!(rule.adapter_id, "totem-adapter-lifx");
        assert_eq!(rule.transport, "mdns");
        assert_eq!(rule.service_type.as_deref(), Some("_lifx._udp"));
        assert!(!rule.third_party);
    }

    #[test]
    fn rules_round_trip_through_the_catalog_json_shape() {
        let json = lifx_discovery_rules_json();
        let parsed: Vec<LifxDiscoveryRule> = serde_json::from_str(&json).expect("round trips");
        assert_eq!(parsed, lifx_discovery_rules());
        assert!(json.contains("\"transport\":\"mdns\""));
        assert!(lifx_discovery_rules()[0].to_json().contains("mdns-lifx"));
    }
}
