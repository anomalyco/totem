//! Declarative LAN discovery catalog matcher.
//!
//! Solves Home Assistant Marketplace's #1 gap: third-party adapters ship declarative
//! fingerprint rules (JSON/TOML-serializable) that match mDNS/DNS-SD and SSDP/UPnP
//! announcements identically to built-in adapters, without privileged core hooks.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schemas::{CatalogMatch, DiscoveryTransport};

/// One declarative discovery matcher rule belonging to a built-in or third-party Adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogRule {
    pub adapter_id: String,
    pub rule_name: String,
    pub display_name: String,
    #[serde(default)]
    pub third_party: bool,
    pub transport: DiscoveryTransport,
    /// Optional service type / ST / NT pattern (exact match ignoring trailing `.local.`,
    /// or trailing `*` prefix match).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_type: Option<String>,
    /// Optional case-insensitive prefix on the instance name or USN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_prefix: Option<String>,
    /// Required case-insensitive exact key/value matches in mDNS TXT or SSDP headers.
    #[serde(default)]
    pub properties_equals: BTreeMap<String, String>,
    /// Required case-insensitive substring matches in mDNS TXT or SSDP headers.
    #[serde(default)]
    pub properties_contains: BTreeMap<String, String>,
}

impl CatalogRule {
    /// Returns `true` if this rule matches the observed LAN service fingerprint.
    pub fn matches(
        &self,
        transport: DiscoveryTransport,
        service_type: &str,
        instance_name: &str,
        properties: &BTreeMap<String, String>,
    ) -> bool {
        if self.transport != transport {
            return false;
        }

        if let Some(expected_st) = &self.service_type {
            if !service_type_matches(expected_st, service_type) {
                return false;
            }
        }

        if let Some(prefix) = &self.instance_prefix {
            if !instance_name
                .to_ascii_lowercase()
                .starts_with(&prefix.to_ascii_lowercase())
            {
                return false;
            }
        }

        for (k, expected_val) in &self.properties_equals {
            let Some(actual) = lookup_case_insensitive(properties, k) else {
                return false;
            };
            if !actual.eq_ignore_ascii_case(expected_val) {
                return false;
            }
        }

        for (k, needle) in &self.properties_contains {
            let Some(actual) = lookup_case_insensitive(properties, k) else {
                return false;
            };
            if !actual
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase())
            {
                return false;
            }
        }

        true
    }

    pub fn to_match(&self) -> CatalogMatch {
        CatalogMatch {
            adapter_id: self.adapter_id.clone(),
            rule_name: self.rule_name.clone(),
            display_name: self.display_name.clone(),
            third_party: self.third_party,
        }
    }
}

/// Collection of declarative built-in and third-party discovery rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryCatalog {
    pub rules: Vec<CatalogRule>,
}

impl DiscoveryCatalog {
    pub fn new(rules: Vec<CatalogRule>) -> Self {
        Self { rules }
    }

    /// Built-in declarative catalog covering common LAN smart-home & local protocols.
    pub fn default_builtin() -> Self {
        Self {
            rules: vec![
                CatalogRule {
                    adapter_id: "totem-adapter-homekit".to_string(),
                    rule_name: "mdns-hap".to_string(),
                    display_name: "HomeKit Accessory Protocol".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_hap._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "totem-adapter-matter".to_string(),
                    rule_name: "mdns-matter-operational".to_string(),
                    display_name: "Matter Operational Node".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_matter._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "totem-adapter-matter".to_string(),
                    rule_name: "mdns-matter-commissionable".to_string(),
                    display_name: "Matter Commissionable Node".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_matterc._udp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "totem-adapter-esphome".to_string(),
                    rule_name: "mdns-esphomelib".to_string(),
                    display_name: "ESPHome Native API".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_esphomelib._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "totem-adapter-hue".to_string(),
                    rule_name: "mdns-hue-bridge".to_string(),
                    display_name: "Philips Hue Bridge".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_hue._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "totem-adapter-hue".to_string(),
                    rule_name: "ssdp-hue-bridge".to_string(),
                    display_name: "Philips Hue Bridge (SSDP)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("upnp:rootdevice".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::from([(
                        "server".to_string(),
                        "IpBridge".to_string(),
                    )]),
                },
                CatalogRule {
                    adapter_id: "totem-adapter-mqtt".to_string(),
                    rule_name: "mdns-mqtt-broker".to_string(),
                    display_name: "MQTT Broker".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_mqtt._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "totem-adapter-cast".to_string(),
                    rule_name: "mdns-googlecast".to_string(),
                    display_name: "Google Cast".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_googlecast._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "totem-adapter-sonos".to_string(),
                    rule_name: "ssdp-sonos-zoneplayer".to_string(),
                    display_name: "Sonos Speaker".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("urn:schemas-upnp-org:device:ZonePlayer:1".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
            ],
        }
    }

    /// Adds a declarative rule (for example from a third-party adapter manifest or catalog index).
    pub fn add_rule(&mut self, rule: CatalogRule) {
        self.rules.push(rule);
    }

    /// Merges additional catalog rules (e.g. loaded from a third-party marketplace index JSON).
    pub fn extend_from_json(&mut self, json_str: &str) -> Result<usize, serde_json::Error> {
        let extra: Vec<CatalogRule> = serde_json::from_str(json_str)?;
        let count = extra.len();
        self.rules.extend(extra);
        Ok(count)
    }

    /// Evaluates all rules against an observed service and returns deterministic sorted matches.
    pub fn match_service(
        &self,
        transport: DiscoveryTransport,
        service_type: &str,
        instance_name: &str,
        properties: &BTreeMap<String, String>,
    ) -> Vec<CatalogMatch> {
        let mut matches: Vec<CatalogMatch> = self
            .rules
            .iter()
            .filter(|r| r.matches(transport, service_type, instance_name, properties))
            .map(CatalogRule::to_match)
            .collect();
        matches.sort();
        matches.dedup();
        matches
    }
}

fn normalize_service_type(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    trimmed
        .strip_suffix(".local")
        .unwrap_or(&trimmed)
        .to_string()
}

fn service_type_matches(pattern: &str, observed: &str) -> bool {
    let pat = normalize_service_type(pattern);
    let obs = normalize_service_type(observed);
    if let Some(prefix) = pat.strip_suffix('*') {
        obs.starts_with(prefix)
    } else {
        pat == obs
    }
}

fn lookup_case_insensitive<'a>(map: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_builtin_and_third_party_declarative_rules() {
        let mut catalog = DiscoveryCatalog::default_builtin();
        let added = catalog
            .extend_from_json(
                r#"[{
                    "adapter_id": "community/wled",
                    "rule_name": "mdns-wled",
                    "display_name": "WLED Strip",
                    "third_party": true,
                    "transport": "mdns",
                    "service_type": "_wled._tcp",
                    "properties_contains": { "mac": "aabb" }
                }]"#,
            )
            .unwrap();
        assert_eq!(added, 1);

        let hap = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_hap._tcp.local.",
            "Front Door._hap._tcp.local.",
            &BTreeMap::new(),
        );
        assert_eq!(hap.len(), 1);
        assert_eq!(hap[0].adapter_id, "totem-adapter-homekit");

        let wled_props = BTreeMap::from([("MAC".to_string(), "AABBCCDDEEFF".to_string())]);
        let wled = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_wled._tcp.local.",
            "desk-led._wled._tcp.local.",
            &wled_props,
        );
        assert_eq!(wled.len(), 1);
        assert_eq!(wled[0].adapter_id, "community/wled");
        assert!(wled[0].third_party);
    }
}
