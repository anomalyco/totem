//! Declarative LAN discovery fingerprints for `totem-adapter-unifi`.
//!
//! `totem-adapter-discovery` matches mDNS/DNS-SD and SSDP/UPnP announcements against
//! declarative rules any adapter may ship. This module is that declaration for UniFi OS
//! consoles, kept as data so the wiring step can hand it straight to
//! `DiscoveryCatalog::add_rule` or `DiscoveryCatalog::extend_from_json` without this crate
//! depending on the discovery adapter.
//!
//! # The authoritative fingerprint is not an announcement
//!
//! Ubiquiti devices answer a **UDP/TCP port 10001 discovery probe** that is broadcast to the
//! LAN — the long-standing `ubnt-discover` service. That probe is what actually identifies a
//! UniFi device, and it is neither mDNS nor SSDP, so no rule in this file can express it. The
//! discovery adapter has no transport for it either, so this adapter does not implement it:
//! an operator configures the console address directly with
//! [`UnifiAdapterConfig::with_console`](crate::UnifiAdapterConfig::with_console).
//!
//! # Verification status of the two rules below
//!
//! **Both rules are unverified hints.** No console was available when they were written:
//!
//! - UniFi OS consoles are commonly reached at `unifi.local`, which suggests an mDNS
//!   announcement, but the service type and instance name a console actually publishes are
//!   not documented. The rule matches an `_https._tcp` service whose instance name starts with
//!   `unifi`, which is a guess.
//! - A console with UPnP discovery enabled answers SSDP, and its `SERVER` header is expected to
//!   name Ubiquiti; the substring below is a guess too.
//!
//! If a console does not appear through passive discovery, configure its address explicitly —
//! that path needs no announcement at all.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Adapter id the discovery catalog should attribute a UniFi match to.
pub const UNIFI_ADAPTER_ID: &str = "totem-adapter-unifi";

/// Rule name of the mDNS fingerprint.
pub const UNIFI_MDNS_RULE_NAME: &str = "mdns-unifi-console";

/// Rule name of the SSDP fingerprint.
pub const UNIFI_SSDP_RULE_NAME: &str = "ssdp-unifi-console";

/// Human-readable name shown for a matched candidate.
pub const UNIFI_DISPLAY_NAME: &str = "UniFi OS Console";

/// mDNS/DNS-SD service type the mDNS rule matches.
pub const UNIFI_MDNS_SERVICE_TYPE: &str = "_https._tcp";

/// Instance-name prefix the mDNS rule matches.
pub const UNIFI_MDNS_INSTANCE_PREFIX: &str = "unifi";

/// SSDP service type the SSDP rule matches.
pub const UNIFI_SSDP_SERVICE_TYPE: &str = "upnp:rootdevice";

/// SSDP header and substring the SSDP rule matches.
pub const UNIFI_SSDP_SERVER_HEADER: &str = "server";

/// Substring the SSDP rule looks for in the `SERVER` header.
pub const UNIFI_SSDP_SERVER_SUBSTRING: &str = "ubiquiti";

/// Port of the Ubiquiti device-discovery probe, which no catalog rule can express.
pub const UNIFI_DISCOVERY_PROBE_PORT: u16 = 10_001;

/// Port a UniFi OS console serves HTTPS on.
pub const UNIFI_DEFAULT_HTTPS_PORT: u16 = 443;

/// Suffix of the link-local name a console is commonly reachable at.
pub const UNIFI_LOCAL_HOST_SUFFIX: &str = ".local";

/// One declarative discovery rule, shaped like `totem-adapter-discovery`'s `CatalogRule`.
///
/// Field names and the `transport` spelling are chosen so the JSON form of this struct is
/// accepted by `DiscoveryCatalog::extend_from_json` unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiDiscoveryRule {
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

impl UnifiDiscoveryRule {
    /// Serializes this rule as the JSON `DiscoveryCatalog::extend_from_json` expects.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "[]".to_string())
    }
}

/// Every discovery rule this adapter ships.
pub fn unifi_discovery_rules() -> Vec<UnifiDiscoveryRule> {
    vec![
        UnifiDiscoveryRule {
            adapter_id: UNIFI_ADAPTER_ID.to_string(),
            rule_name: UNIFI_MDNS_RULE_NAME.to_string(),
            display_name: UNIFI_DISPLAY_NAME.to_string(),
            third_party: false,
            transport: "mdns".to_string(),
            service_type: Some(UNIFI_MDNS_SERVICE_TYPE.to_string()),
            instance_prefix: Some(UNIFI_MDNS_INSTANCE_PREFIX.to_string()),
            properties_equals: BTreeMap::new(),
            properties_contains: BTreeMap::new(),
        },
        UnifiDiscoveryRule {
            adapter_id: UNIFI_ADAPTER_ID.to_string(),
            rule_name: UNIFI_SSDP_RULE_NAME.to_string(),
            display_name: UNIFI_DISPLAY_NAME.to_string(),
            third_party: false,
            transport: "ssdp".to_string(),
            service_type: Some(UNIFI_SSDP_SERVICE_TYPE.to_string()),
            instance_prefix: None,
            properties_equals: BTreeMap::new(),
            properties_contains: BTreeMap::from([(
                UNIFI_SSDP_SERVER_HEADER.to_string(),
                UNIFI_SSDP_SERVER_SUBSTRING.to_string(),
            )]),
        },
    ]
}

/// The rules as a JSON array, ready for `DiscoveryCatalog::extend_from_json`.
pub fn unifi_discovery_rules_json() -> String {
    serde_json::to_string(&unifi_discovery_rules()).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ships_one_mdns_and_one_ssdp_rule() {
        let rules = unifi_discovery_rules();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].adapter_id, UNIFI_ADAPTER_ID);
        assert_eq!(rules[0].transport, "mdns");
        assert_eq!(
            rules[0].service_type.as_deref(),
            Some(UNIFI_MDNS_SERVICE_TYPE)
        );
        assert_eq!(rules[1].transport, "ssdp");
        assert!(rules.iter().all(|rule| !rule.third_party));
    }

    #[test]
    fn rules_round_trip_through_the_catalog_json_shape() {
        let json = unifi_discovery_rules_json();
        let parsed: Vec<UnifiDiscoveryRule> = serde_json::from_str(&json).expect("round trips");
        assert_eq!(parsed, unifi_discovery_rules());
        assert!(json.contains("\"transport\":\"mdns\""));
        assert!(json.contains("\"transport\":\"ssdp\""));
        assert!(unifi_discovery_rules()[0]
            .to_json()
            .contains(UNIFI_MDNS_RULE_NAME));
    }
}
