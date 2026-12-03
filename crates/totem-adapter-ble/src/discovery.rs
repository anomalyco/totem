//! Declarative LAN discovery fingerprints for `totem-adapter-ble`.
//!
//! [`totem-adapter-discovery`](https://github.com/anomalyco/totem) matches mDNS/DNS-SD and
//! SSDP/UPnP announcements against declarative rules that any Adapter may ship. This module is
//! that declaration for passive Bluetooth Low Energy sensors, kept as data so the wiring step
//! can hand it straight to `DiscoveryCatalog::add_rule` or `DiscoveryCatalog::extend_from_json`
//! without this crate depending on the discovery Adapter.
//!
//! # The authoritative fingerprint is the advertisement itself
//!
//! None of the four formats this Adapter decodes announces anything over mDNS or SSDP. A
//! BTHome sensor, a RuuviTag, a SwitchBot meter and a Xiaomi MiBeacon device are found by
//! listening for their advertisements, which is what [`crate::BleAdapter`] does for whatever
//! source it is given. No rule is declared for any of them, because a rule that cannot match
//! is worse than no rule: it would report a device that is not there.
//!
//! # The one rule that can match is a source, not a sensor
//!
//! An ESPHome node running the Bluetooth Proxy component republishes the advertisements it
//! hears, which makes it a source this Adapter can read. Such a node does announce over mDNS,
//! under `_esphomelib._tcp`, so one rule is declared for it. It overlaps by design with the
//! ESPHome Adapter's own `_esphomelib._tcp` rule: the same announcement is both an ESPHome node
//! and a candidate source of advertisements, and which Adapter a host acts on is the host's
//! decision.
//!
//! # Verification status
//!
//! The `_esphomelib._tcp` service type is the one the discovery catalog already matches for the
//! ESPHome Adapter, and is **not verified against a live device in this repository**. Treat it
//! as a hint. Nothing here is copied from another project.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Adapter id the discovery catalog should attribute a match to.
pub const BLE_ADAPTER_ID: &str = "totem-adapter-ble";
/// Rule name of the mDNS fingerprint.
pub const BLE_MDNS_RULE_NAME: &str = "mdns-ble-proxy";
/// Human-readable name shown for a matched candidate.
pub const BLE_DISPLAY_NAME: &str = "ESPHome Bluetooth Proxy (BLE advertisement source)";
/// mDNS/DNS-SD service type an ESPHome node announces under.
pub const BLE_MDNS_SERVICE_TYPE: &str = "_esphomelib._tcp";

/// One declarative discovery rule, shaped like `totem-adapter-discovery`'s `CatalogRule`.
///
/// Field names and the `transport` spelling are chosen so the JSON form of this struct is
/// accepted by `DiscoveryCatalog::extend_from_json` unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleDiscoveryRule {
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

impl BleDiscoveryRule {
    /// Serializes this rule as the JSON `DiscoveryCatalog::extend_from_json` expects.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "[]".to_string())
    }
}

/// Every discovery rule this Adapter ships.
pub fn ble_discovery_rules() -> Vec<BleDiscoveryRule> {
    vec![BleDiscoveryRule {
        adapter_id: BLE_ADAPTER_ID.to_string(),
        rule_name: BLE_MDNS_RULE_NAME.to_string(),
        display_name: BLE_DISPLAY_NAME.to_string(),
        third_party: false,
        transport: "mdns".to_string(),
        service_type: Some(BLE_MDNS_SERVICE_TYPE.to_string()),
        instance_prefix: None,
        properties_equals: BTreeMap::new(),
        properties_contains: BTreeMap::new(),
    }]
}

/// The rules as a JSON array, ready for `DiscoveryCatalog::extend_from_json`.
pub fn ble_discovery_rules_json() -> String {
    serde_json::to_string(&ble_discovery_rules()).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ships_exactly_one_mdns_rule_and_no_sensor_rules() {
        let rules = ble_discovery_rules();
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        assert_eq!(rule.adapter_id, "totem-adapter-ble");
        assert_eq!(rule.transport, "mdns");
        assert_eq!(rule.service_type.as_deref(), Some("_esphomelib._tcp"));
        assert!(!rule.third_party);
    }

    #[test]
    fn rules_round_trip_through_the_catalog_json_shape() {
        let json = ble_discovery_rules_json();
        let parsed: Vec<BleDiscoveryRule> = serde_json::from_str(&json).expect("round trips");
        assert_eq!(parsed, ble_discovery_rules());
        assert!(json.contains("\"transport\":\"mdns\""));
        assert!(ble_discovery_rules()[0]
            .to_json()
            .contains("mdns-ble-proxy"));
    }
}
