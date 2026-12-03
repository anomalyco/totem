//! Declarative LAN discovery fingerprints for `totem-adapter-vacuum`.
//!
//! `totem-adapter-discovery` matches mDNS/DNS-SD and SSDP/UPnP announcements against
//! declarative rules that any adapter may ship. This module is that declaration for robots
//! running Valetudo, kept as data so the wiring step can hand it straight to
//! `DiscoveryCatalog::add_rule` or `DiscoveryCatalog::extend_from_json` without this crate
//! depending on the discovery adapter.
//!
//! # The authoritative fingerprint is the protocol itself
//!
//! Valetudo replaces a robot's cloud with a local HTTP API on port 80, and it does not require
//! any announcement to be reachable: a robot is a Valetudo robot when
//! `GET /api/v2/robot/state` answers with the attribute vocabulary this crate's codec models.
//! [`looks_like_valetudo_state`] is that check, and it is the one a host should trust.
//!
//! # Verification status
//!
//! **Neither rule below is verified against a live robot or a live announcement in this
//! repository.** They are hints for passive discovery, and both are marked as such:
//!
//! - the mDNS service type `_valetudo._tcp` is what community tooling around Valetudo is
//!   reported to advertise; Valetudo itself is not documented to run an mDNS responder, so a
//!   robot may never appear through this rule;
//! - the SSDP rule matches a `SERVER` header containing `valetudo`, which would only appear if
//!   a robot's stock firmware (or a reverse proxy in front of it) still answers `M-SEARCH`.
//!   Valetudo is not documented to implement SSDP, so this rule is expected to match nothing on
//!   a plain Valetudo install.
//!
//! Both are shipped anyway because a rule that cannot match costs nothing, whereas a missing
//! rule silently drops a candidate. If a robot does not appear through passive discovery, add
//! its address with [`VacuumConfig::new`](crate::VacuumConfig::new) and let the adapter poll it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use crate::codec::{looks_like_valetudo_state, STATE_PATH as VALETUDO_STATE_PATH};

/// Adapter id the discovery catalog should attribute a Valetudo match to.
pub const VACUUM_ADAPTER_ID: &str = "totem-adapter-vacuum";
/// Rule name of the mDNS fingerprint.
pub const VACUUM_MDNS_RULE_NAME: &str = "mdns-valetudo";
/// Rule name of the SSDP fingerprint.
pub const VACUUM_SSDP_RULE_NAME: &str = "ssdp-valetudo";
/// Human-readable name shown for a matched candidate.
pub const VACUUM_DISPLAY_NAME: &str = "Valetudo Robot Vacuum";
/// mDNS/DNS-SD service type a Valetudo robot is reported to advertise (unverified).
pub const VACUUM_MDNS_SERVICE_TYPE: &str = "_valetudo._tcp";
/// SSDP header the SSDP rule looks in (unverified).
pub const VACUUM_SSDP_HEADER: &str = "server";
/// Substring the SSDP rule looks for in that header (unverified).
pub const VACUUM_SSDP_NEEDLE: &str = "valetudo";
/// Port a Valetudo robot serves its local HTTP API on.
pub const VALETUDO_HTTP_PORT: u16 = 80;

/// One declarative discovery rule, shaped like `totem-adapter-discovery`'s `CatalogRule`.
///
/// Field names and the `transport` spelling are chosen so the JSON form of this struct is
/// accepted by `DiscoveryCatalog::extend_from_json` unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacuumDiscoveryRule {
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

impl VacuumDiscoveryRule {
    /// Serializes this rule as the JSON `DiscoveryCatalog::extend_from_json` expects.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "[]".to_string())
    }
}

/// Every discovery rule this adapter ships.
#[must_use]
pub fn vacuum_discovery_rules() -> Vec<VacuumDiscoveryRule> {
    let mut ssdp_contains = BTreeMap::new();
    ssdp_contains.insert(
        VACUUM_SSDP_HEADER.to_string(),
        VACUUM_SSDP_NEEDLE.to_string(),
    );

    vec![
        VacuumDiscoveryRule {
            adapter_id: VACUUM_ADAPTER_ID.to_string(),
            rule_name: VACUUM_MDNS_RULE_NAME.to_string(),
            display_name: VACUUM_DISPLAY_NAME.to_string(),
            third_party: false,
            transport: "mdns".to_string(),
            service_type: Some(VACUUM_MDNS_SERVICE_TYPE.to_string()),
            instance_prefix: None,
            properties_equals: BTreeMap::new(),
            properties_contains: BTreeMap::new(),
        },
        VacuumDiscoveryRule {
            adapter_id: VACUUM_ADAPTER_ID.to_string(),
            rule_name: VACUUM_SSDP_RULE_NAME.to_string(),
            display_name: VACUUM_DISPLAY_NAME.to_string(),
            third_party: false,
            transport: "ssdp".to_string(),
            service_type: None,
            instance_prefix: None,
            properties_equals: BTreeMap::new(),
            properties_contains: ssdp_contains,
        },
    ]
}

/// The rules as a JSON array, ready for `DiscoveryCatalog::extend_from_json`.
#[must_use]
pub fn vacuum_discovery_rules_json() -> String {
    serde_json::to_string(&vacuum_discovery_rules()).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ships_one_mdns_and_one_ssdp_rule() {
        let rules = vacuum_discovery_rules();
        assert_eq!(rules.len(), 2);

        let mdns = &rules[0];
        assert_eq!(mdns.adapter_id, VACUUM_ADAPTER_ID);
        assert_eq!(mdns.rule_name, VACUUM_MDNS_RULE_NAME);
        assert_eq!(mdns.transport, "mdns");
        assert_eq!(mdns.service_type.as_deref(), Some("_valetudo._tcp"));
        assert!(!mdns.third_party);

        let ssdp = &rules[1];
        assert_eq!(ssdp.rule_name, VACUUM_SSDP_RULE_NAME);
        assert_eq!(ssdp.transport, "ssdp");
        assert_eq!(ssdp.service_type, None);
        assert_eq!(
            ssdp.properties_contains.get(VACUUM_SSDP_HEADER).map(String::as_str),
            Some("valetudo")
        );
    }

    #[test]
    fn rules_round_trip_through_the_catalog_json_shape() {
        let json = vacuum_discovery_rules_json();
        let parsed: Vec<VacuumDiscoveryRule> =
            serde_json::from_str(&json).expect("the rules round trip");
        assert_eq!(parsed, vacuum_discovery_rules());
        assert!(json.contains("\"transport\":\"mdns\""));
        assert!(json.contains("\"transport\":\"ssdp\""));
        assert!(vacuum_discovery_rules()[0].to_json().contains("mdns-valetudo"));
    }

    #[test]
    fn the_probe_is_the_state_document_check() {
        assert!(looks_like_valetudo_state(
            br#"{"attributes":[{"__class":"StatusStateAttribute","value":"docked"}]}"#
        ));
        assert!(!looks_like_valetudo_state(br#"{"status":"ok"}"#));
        assert_eq!(VALETUDO_STATE_PATH, "/api/v2/robot/state");
    }
}
