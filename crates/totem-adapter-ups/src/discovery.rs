//! Declarative LAN discovery fingerprints for `totem-adapter-ups`.
//!
//! [`totem-adapter-discovery`](https://github.com/anomalyco/totem) matches mDNS/DNS-SD and
//! SSDP/UPnP announcements against declarative rules that any adapter may ship. This module is
//! that declaration for a NUT data server, kept as data so the wiring step can hand it straight to
//! `DiscoveryCatalog::add_rule` or `DiscoveryCatalog::extend_from_json` without this crate
//! depending on the discovery adapter.
//!
//! # The authoritative fingerprint is the protocol itself
//!
//! A NUT deployment is found by connecting to TCP port 3493 and asking `LIST UPS` — that is what
//! [`crate::UpsAdapter`] does for every configured target, and it needs no announcement on the LAN
//! at all. The mDNS rule below is a convenience for passive discovery, not a requirement.
//!
//! # What NUT itself publishes
//!
//! NUT's own scanner browses the DNS-SD service type `_upsd._tcp` and documents the publication
//! shape it expects:
//!
//! ```text
//! avahi-publish -s nut _upsd._tcp 3493 txtvers=1 protovers=1.0.0 device_list="dev1;dev2"
//! ```
//!
//! The `device_list` TXT key is a semicolon-separated list of the unit names that server serves,
//! which is exactly the information `LIST UPS` would return. This crate's rule therefore matches
//! on the service type alone and does **not** require `device_list`, because a server that
//! publishes without it is still a server worth probing — the scanner's own fallback is to connect
//! to the announced port and ask.
//!
//! # Verification status
//!
//! The service type and TXT keys above are quoted from NUT's own source and documentation and are
//! treated as verified. What is **not** verified in this repository is that any particular
//! deployment publishes them: mDNS announcement in NUT is a build-time option (`--with-avahi`),
//! so a server built without it is reachable only by address. Treat the rule as a hint and add
//! the address with
//! [`UpsAdapterConfig::with_static_targets`](crate::UpsAdapterConfig::with_static_targets) when
//! passive discovery finds nothing.
//!
//! # No SSDP rule
//!
//! NUT does not speak SSDP/UPnP and publishes no `ST` header, so no SSDP rule is declared rather
//! than declaring one that can never match.
//!
//! # Sources
//!
//! - NUT `tools/nut-scanner/scan_avahi.c` (the `_upsd._tcp` browse and the example publication):
//!   <https://github.com/networkupstools/nut/blob/master/tools/nut-scanner/scan_avahi.c>
//! - `nutscan(3)` — NUT device discovery library:
//!   <https://networkupstools.org/docs/man/nutscan.html>
//! - NUT user manual, Avahi/mDNS build option:
//!   <https://networkupstools.org/docs/user-manual.pdf>

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Adapter id the discovery catalog should attribute a NUT match to.
pub const UPS_ADAPTER_ID: &str = "totem-adapter-ups";

/// Rule name of the mDNS fingerprint.
pub const UPS_MDNS_RULE_NAME: &str = "mdns-nut-upsd";

/// Human-readable name shown for a matched candidate.
pub const UPS_DISPLAY_NAME: &str = "NUT UPS Server";

/// DNS-SD service type NUT's own scanner browses for a data server.
pub const UPS_MDNS_SERVICE_TYPE: &str = "_upsd._tcp";

/// TXT key carrying the announcement format version.
pub const UPS_MDNS_TXT_VERSION_KEY: &str = "txtvers";

/// TXT key carrying the NUT protocol version the server speaks.
pub const UPS_MDNS_PROTO_VERSION_KEY: &str = "protovers";

/// TXT key carrying the semicolon-separated list of unit names the server serves.
pub const UPS_MDNS_DEVICE_LIST_KEY: &str = "device_list";

/// TCP port `upsd` listens on.
///
/// Re-exported from [`crate::nut`] so the discovery declaration and the codec cannot drift.
pub use crate::nut::NUT_DEFAULT_PORT;

/// One declarative discovery rule, shaped like `totem-adapter-discovery`'s `CatalogRule`.
///
/// Field names and the `transport` spelling are chosen so the JSON form of this struct is accepted
/// by `DiscoveryCatalog::extend_from_json` unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsDiscoveryRule {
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

impl UpsDiscoveryRule {
    /// Serializes this rule as the JSON `DiscoveryCatalog::extend_from_json` expects.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "[]".to_string())
    }
}

/// Every discovery rule this adapter ships.
pub fn ups_discovery_rules() -> Vec<UpsDiscoveryRule> {
    vec![UpsDiscoveryRule {
        adapter_id: UPS_ADAPTER_ID.to_string(),
        rule_name: UPS_MDNS_RULE_NAME.to_string(),
        display_name: UPS_DISPLAY_NAME.to_string(),
        third_party: false,
        transport: "mdns".to_string(),
        service_type: Some(UPS_MDNS_SERVICE_TYPE.to_string()),
        instance_prefix: None,
        properties_equals: BTreeMap::new(),
        properties_contains: BTreeMap::new(),
    }]
}

/// The rules as a JSON array, ready for `DiscoveryCatalog::extend_from_json`.
pub fn ups_discovery_rules_json() -> String {
    serde_json::to_string(&ups_discovery_rules()).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ships_exactly_one_mdns_rule_and_no_ssdp_rule() {
        let rules = ups_discovery_rules();
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        assert_eq!(rule.adapter_id, "totem-adapter-ups");
        assert_eq!(rule.transport, "mdns");
        assert_eq!(rule.service_type.as_deref(), Some("_upsd._tcp"));
        assert!(!rule.third_party);
        assert!(
            !rules.iter().any(|rule| rule.transport == "ssdp"),
            "NUT publishes no SSDP announcement, so no rule may claim one"
        );
    }

    #[test]
    fn the_rule_does_not_require_a_txt_key_that_a_server_may_omit() {
        let rule = &ups_discovery_rules()[0];
        assert!(rule.properties_equals.is_empty());
        assert!(rule.properties_contains.is_empty());
        assert!(rule.instance_prefix.is_none());
    }

    #[test]
    fn rules_round_trip_through_the_catalog_json_shape() {
        let json = ups_discovery_rules_json();
        let parsed: Vec<UpsDiscoveryRule> = serde_json::from_str(&json).expect("round trips");
        assert_eq!(parsed, ups_discovery_rules());
        assert!(json.contains("\"transport\":\"mdns\""));
        assert!(json.contains("\"service_type\":\"_upsd._tcp\""));
        assert!(ups_discovery_rules()[0].to_json().contains("mdns-nut-upsd"));
    }

    #[test]
    fn the_declared_port_is_the_codec_port() {
        assert_eq!(NUT_DEFAULT_PORT, 3493);
    }
}
