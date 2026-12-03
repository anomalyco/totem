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
                // WLED announces itself over mDNS/DNS-SD as `_wled._tcp`. The service type is
                // the fingerprint; no TXT property is required, so a controller that sends
                // none is still attributed. SSDP is not claimed: a controller answers
                // `M-SEARCH` with a `SERVER:` header naming its firmware, which is a weaker
                // signal than the service type and would double-match unrelated devices.
                CatalogRule {
                    adapter_id: "totem-adapter-wled".to_string(),
                    rule_name: "mdns-wled".to_string(),
                    display_name: "WLED Controller".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_wled._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // LIFX devices are found authoritatively by broadcasting a `GetService` frame
                // on UDP 56700, which needs no responder on the LAN. The mDNS rule below is a
                // passive convenience and is reported by community tooling rather than
                // verified against a live device, so a host must treat a match as a hint.
                // LIFX devices are not known to answer SSDP, so no SSDP rule is declared.
                CatalogRule {
                    adapter_id: "totem-adapter-lifx".to_string(),
                    rule_name: "mdns-lifx".to_string(),
                    display_name: "LIFX Light".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_lifx._udp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // TP-Link publishes `_tplink._tcp.local` as the Bonjour service to reflect for
                // its devices. Which families actually announce it is inferred rather than
                // verified, and legacy Kasa devices are found authoritatively by the UDP 9999
                // probe instead. No SSDP fingerprint is declared: none could be confirmed, so
                // a host that observes one must not be told this adapter matches it.
                CatalogRule {
                    adapter_id: "totem-adapter-tplink".to_string(),
                    rule_name: "mdns-tplink".to_string(),
                    display_name: "TP-Link Kasa / Tapo".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_tplink._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Zigbee2MQTT advertises no service of its own: it is reached through an MQTT
                // broker, and brokers commonly announce `_mqtt._tcp`. That announcement says
                // "there is a broker here", not "there is a Zigbee bridge behind it", so this
                // rule deliberately co-matches with `mdns-mqtt-broker` and a host must confirm
                // a candidate by reading `<prefix>/bridge/devices` before building an
                // adapter. Neither Zigbee2MQTT nor a stock broker answers SSDP, so no SSDP
                // rule is declared rather than declaring one that could never match.
                CatalogRule {
                    adapter_id: "totem-adapter-zigbee".to_string(),
                    rule_name: "mdns-zigbee2mqtt-broker".to_string(),
                    display_name: "Zigbee2MQTT Bridge (candidate: confirm over MQTT)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_mqtt._tcp".to_string()),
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
        // The built-in WLED rule matches on the service type alone, so a third-party rule
        // narrowed by a TXT property matches alongside it rather than instead of it.
        assert_eq!(wled.len(), 2);
        assert_eq!(wled[0].adapter_id, "community/wled");
        assert!(wled[0].third_party);
        assert_eq!(wled[1].adapter_id, "totem-adapter-wled");
        assert!(!wled[1].third_party);
    }

    #[test]
    fn builtin_rules_cover_the_wave_one_local_adapters() {
        let catalog = DiscoveryCatalog::default_builtin();
        let empty = BTreeMap::new();

        // Sonos: SSDP `ZonePlayer` search target.
        let sonos = catalog.match_service(
            DiscoveryTransport::Ssdp,
            "urn:schemas-upnp-org:device:ZonePlayer:1",
            "uuid:RINCON_0000000000001400::urn:schemas-upnp-org:device:ZonePlayer:1",
            &empty,
        );
        assert_eq!(sonos.len(), 1);
        assert_eq!(sonos[0].adapter_id, "totem-adapter-sonos");

        // WLED: mDNS `_wled._tcp`, matched with or without a trailing `.local.`.
        for observed in ["_wled._tcp", "_wled._tcp.local."] {
            let wled = catalog.match_service(
                DiscoveryTransport::Mdns,
                observed,
                "desk-led._wled._tcp.local.",
                &empty,
            );
            assert_eq!(wled.len(), 1, "unexpected matches for {observed}");
            assert_eq!(wled[0].adapter_id, "totem-adapter-wled");
        }

        // LIFX: mDNS `_lifx._udp`.
        let lifx = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_lifx._udp.local.",
            "kitchen-lamp._lifx._udp.local.",
            &empty,
        );
        assert_eq!(lifx.len(), 1);
        assert_eq!(lifx[0].adapter_id, "totem-adapter-lifx");

        // TP-Link: mDNS `_tplink._tcp`, and deliberately no SSDP claim.
        let tplink = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_tplink._tcp.local.",
            "bench-plug._tplink._tcp.local.",
            &empty,
        );
        assert_eq!(tplink.len(), 1);
        assert_eq!(tplink[0].adapter_id, "totem-adapter-tplink");
        assert!(catalog
            .match_service(
                DiscoveryTransport::Ssdp,
                "upnp:rootdevice",
                "uuid:tplink-plug::upnp:rootdevice",
                &empty,
            )
            .is_empty());

        // Zigbee2MQTT: a broker is only a candidate, so the MQTT rule matches too.
        let broker = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_mqtt._tcp.local.",
            "mosquitto._mqtt._tcp.local.",
            &empty,
        );
        let ids: Vec<&str> = broker
            .iter()
            .map(|matched| matched.adapter_id.as_str())
            .collect();
        assert_eq!(ids, vec!["totem-adapter-mqtt", "totem-adapter-zigbee"]);
        assert!(broker
            .iter()
            .all(|matched| matched.rule_name != "mdns-zigbee2mqtt-broker"
                || matched.display_name.contains("confirm over MQTT")));
    }
}
