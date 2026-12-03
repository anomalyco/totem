//! Declarative LAN discovery fingerprints for `totem-adapter-frigate`.
//!
//! `totem-adapter-discovery` matches mDNS/DNS-SD and SSDP/UPnP announcements against
//! declarative rules any adapter may ship. This module is that declaration for Frigate NVRs and
//! Reolink cameras, kept as data so the wiring step can hand it straight to
//! `DiscoveryCatalog::add_rule` or `DiscoveryCatalog::extend_from_json` without this crate
//! depending on the discovery adapter.
//!
//! # Every rule here is an unverified hint
//!
//! Neither vendor documents an mDNS or SSDP announcement, and no device was available when
//! these rules were written. They are declared so a host that observes a plausible announcement
//! can attribute it, and they are marked here so an operator knows not to trust them:
//!
//! - **Frigate** is normally reached at `http://<host>:5000` (unauthenticated internal port) or
//!   `https://<host>:8971` (authenticated). It publishes no documented mDNS service, so the rule
//!   matches an `_http._tcp` instance whose name starts with `frigate` — a guess.
//! - **Reolink** cameras and NVRs answer ONVIF WS-Discovery on port 8000 and RTSP on 554. The
//!   authoritative fingerprint is therefore neither mDNS nor SSDP, and **no rule in this file
//!   can express it**. The mDNS rule matches an `_rtsp._tcp` instance whose TXT `model` contains
//!   `reolink`, and the SSDP rule matches a `SERVER` header containing `reolink`; both are
//!   guesses.
//!
//! A device that does not appear through passive discovery is configured explicitly with
//! [`FrigateAdapterConfig::with_host`](crate::FrigateAdapterConfig::with_host), which needs no
//! announcement at all. A Reolink camera that *is* discovered over ONVIF may be better served by
//! `totem-adapter-camera`; this adapter exists for the vendor's own AI and doorbell state, which
//! ONVIF does not carry.
//!
//! # Sources
//!
//! - Frigate's ports and authentication: <https://docs.frigate.video/configuration/authentication>
//! - Reolink's ONVIF port 8000, RTSP 554 and HTTP 80 on a doorbell:
//!   <https://xprs.dev/firmware/models/reolink-d340w/docs/device-capabilities.md>

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Adapter id the discovery catalog should attribute a match to.
pub const FRIGATE_ADAPTER_ID: &str = "totem-adapter-frigate";

/// Rule name of the Frigate mDNS fingerprint.
pub const FRIGATE_MDNS_RULE_NAME: &str = "mdns-frigate-nvr";

/// Human-readable name shown for a matched Frigate candidate.
pub const FRIGATE_DISPLAY_NAME: &str = "Frigate NVR";

/// mDNS/DNS-SD service type the Frigate rule matches. **Unverified.**
pub const FRIGATE_MDNS_SERVICE_TYPE: &str = "_http._tcp";

/// Instance-name prefix the Frigate rule matches. **Unverified.**
pub const FRIGATE_MDNS_INSTANCE_PREFIX: &str = "frigate";

/// Port Frigate serves its unauthenticated internal API on.
pub const FRIGATE_INTERNAL_PORT: u16 = 5000;

/// Port Frigate serves its authenticated API on.
pub const FRIGATE_AUTHENTICATED_PORT: u16 = 8971;

/// Rule name of the Reolink mDNS fingerprint.
pub const REOLINK_MDNS_RULE_NAME: &str = "mdns-reolink-camera";

/// Rule name of the Reolink SSDP fingerprint.
pub const REOLINK_SSDP_RULE_NAME: &str = "ssdp-reolink-camera";

/// Human-readable name shown for a matched Reolink candidate.
pub const REOLINK_DISPLAY_NAME: &str = "Reolink camera or NVR";

/// mDNS/DNS-SD service type the Reolink rule matches. **Unverified.**
pub const REOLINK_MDNS_SERVICE_TYPE: &str = "_rtsp._tcp";

/// mDNS TXT key the Reolink rule inspects. **Unverified.**
pub const REOLINK_MDNS_PROPERTY_KEY: &str = "model";

/// Substring the Reolink mDNS rule looks for in that TXT key. **Unverified.**
pub const REOLINK_MDNS_PROPERTY_SUBSTRING: &str = "reolink";

/// SSDP service type the Reolink rule matches. **Unverified.**
pub const REOLINK_SSDP_SERVICE_TYPE: &str = "upnp:rootdevice";

/// SSDP header the Reolink rule inspects. **Unverified.**
pub const REOLINK_SSDP_SERVER_HEADER: &str = "server";

/// Substring the Reolink SSDP rule looks for in that header. **Unverified.**
pub const REOLINK_SSDP_SERVER_SUBSTRING: &str = "reolink";

/// Port a Reolink device serves its CGI API on over cleartext HTTP.
pub const REOLINK_HTTP_PORT: u16 = 80;

/// Port a Reolink device answers ONVIF WS-Discovery on, which no catalog rule can express.
pub const REOLINK_ONVIF_PORT: u16 = 8000;

/// One declarative discovery rule, shaped like `totem-adapter-discovery`'s `CatalogRule`.
///
/// Field names and the `transport` spelling are chosen so the JSON form of this struct is
/// accepted by `DiscoveryCatalog::extend_from_json` unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrigateDiscoveryRule {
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

impl FrigateDiscoveryRule {
    /// Serializes this rule as the JSON `DiscoveryCatalog::extend_from_json` expects.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "[]".to_string())
    }
}

fn rule(
    rule_name: &str,
    display_name: &str,
    transport: &str,
    service_type: &str,
    instance_prefix: Option<&str>,
    properties_contains: &[(&str, &str)],
) -> FrigateDiscoveryRule {
    FrigateDiscoveryRule {
        adapter_id: FRIGATE_ADAPTER_ID.to_string(),
        rule_name: rule_name.to_string(),
        display_name: display_name.to_string(),
        third_party: false,
        transport: transport.to_string(),
        service_type: Some(service_type.to_string()),
        instance_prefix: instance_prefix.map(str::to_string),
        properties_equals: BTreeMap::new(),
        properties_contains: properties_contains
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect(),
    }
}

/// Every discovery rule this adapter ships. All of them are unverified hints; see the module
/// documentation.
#[must_use]
pub fn frigate_discovery_rules() -> Vec<FrigateDiscoveryRule> {
    vec![
        rule(
            FRIGATE_MDNS_RULE_NAME,
            FRIGATE_DISPLAY_NAME,
            "mdns",
            FRIGATE_MDNS_SERVICE_TYPE,
            Some(FRIGATE_MDNS_INSTANCE_PREFIX),
            &[],
        ),
        rule(
            REOLINK_MDNS_RULE_NAME,
            REOLINK_DISPLAY_NAME,
            "mdns",
            REOLINK_MDNS_SERVICE_TYPE,
            None,
            &[(
                REOLINK_MDNS_PROPERTY_KEY,
                REOLINK_MDNS_PROPERTY_SUBSTRING,
            )],
        ),
        rule(
            REOLINK_SSDP_RULE_NAME,
            REOLINK_DISPLAY_NAME,
            "ssdp",
            REOLINK_SSDP_SERVICE_TYPE,
            None,
            &[(
                REOLINK_SSDP_SERVER_HEADER,
                REOLINK_SSDP_SERVER_SUBSTRING,
            )],
        ),
    ]
}

/// The rules as a JSON array, ready for `DiscoveryCatalog::extend_from_json`.
#[must_use]
pub fn frigate_discovery_rules_json() -> String {
    serde_json::to_string(&frigate_discovery_rules()).unwrap_or_else(|_| "[]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ships_two_mdns_and_one_ssdp_rule() {
        let rules = frigate_discovery_rules();
        assert_eq!(rules.len(), 3);
        assert!(rules.iter().all(|rule| !rule.third_party));
        assert!(rules.iter().all(|rule| rule.adapter_id == FRIGATE_ADAPTER_ID));
        assert_eq!(
            rules
                .iter()
                .filter(|rule| rule.transport == "mdns")
                .count(),
            2
        );
        assert_eq!(
            rules.iter().filter(|rule| rule.transport == "ssdp").count(),
            1
        );
    }

    #[test]
    fn the_frigate_rule_names_the_instance_prefix() {
        let rules = frigate_discovery_rules();
        let frigate = rules
            .iter()
            .find(|rule| rule.rule_name == FRIGATE_MDNS_RULE_NAME)
            .expect("frigate rule");
        assert_eq!(
            frigate.service_type.as_deref(),
            Some(FRIGATE_MDNS_SERVICE_TYPE)
        );
        assert_eq!(
            frigate.instance_prefix.as_deref(),
            Some(FRIGATE_MDNS_INSTANCE_PREFIX)
        );
        assert!(frigate.properties_contains.is_empty());
    }

    #[test]
    fn the_reolink_rules_look_for_the_vendor_name() {
        let rules = frigate_discovery_rules();
        for name in [REOLINK_MDNS_RULE_NAME, REOLINK_SSDP_RULE_NAME] {
            let rule = rules
                .iter()
                .find(|rule| rule.rule_name == name)
                .expect("reolink rule");
            assert!(
                rule.properties_contains
                    .values()
                    .any(|value| value == REOLINK_SSDP_SERVER_SUBSTRING),
                "{name} must look for the vendor name"
            );
        }
    }

    #[test]
    fn rules_round_trip_through_the_catalog_json_shape() {
        let json = frigate_discovery_rules_json();
        let parsed: Vec<FrigateDiscoveryRule> = serde_json::from_str(&json).expect("round trips");
        assert_eq!(parsed, frigate_discovery_rules());
        assert!(json.contains("\"transport\":\"mdns\""));
        assert!(json.contains("\"transport\":\"ssdp\""));
        assert!(frigate_discovery_rules()[0]
            .to_json()
            .contains(FRIGATE_MDNS_RULE_NAME));
    }
}
