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
                    adapter_id: "wrath-adapter-homekit".to_string(),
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
                    adapter_id: "wrath-adapter-matter".to_string(),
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
                    adapter_id: "wrath-adapter-matter".to_string(),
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
                    adapter_id: "wrath-adapter-esphome".to_string(),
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
                    adapter_id: "wrath-adapter-hue".to_string(),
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
                    adapter_id: "wrath-adapter-hue".to_string(),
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
                    adapter_id: "wrath-adapter-mqtt".to_string(),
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
                    adapter_id: "wrath-adapter-cast".to_string(),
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
                    adapter_id: "wrath-adapter-lutron".to_string(),
                    rule_name: "mdns-lutron".to_string(),
                    display_name: "Lutron Caseta Smart Bridge".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_lutron._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-ha-bridge".to_string(),
                    rule_name: "mdns-home-assistant".to_string(),
                    display_name: "Home Assistant".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_home-assistant._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-sonos".to_string(),
                    rule_name: "mdns-sonos".to_string(),
                    display_name: "Sonos Speaker".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_sonos._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-sonos".to_string(),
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
                    adapter_id: "wrath-adapter-wled".to_string(),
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
                    adapter_id: "wrath-adapter-lifx".to_string(),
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
                    adapter_id: "wrath-adapter-tplink".to_string(),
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
                    adapter_id: "wrath-adapter-zigbee".to_string(),
                    rule_name: "mdns-zigbee2mqtt-broker".to_string(),
                    display_name: "Zigbee2MQTT Bridge (candidate: confirm over MQTT)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_mqtt._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Google Cast needs no new rule: `mdns-googlecast` above already attributes
                // `_googlecast._tcp` to `wrath-adapter-cast`, and that service type is the whole
                // fingerprint the Cast adapter reads. A second rule here would duplicate it.
                //
                // Apple TV. `_airplay._tcp` on its own says only "this device speaks AirPlay 2",
                // which is true of every AirPlay receiver, so both rules require the `model` TXT
                // word the adapter itself treats as the only positive evidence: a record naming
                // another model, or none at all, is deliberately not attributed here. The
                // Companion Link service type is published by Apple rather than documented per
                // device, so treat a match as a hint and let the adapter's pairing gate decide.
                CatalogRule {
                    adapter_id: "wrath-adapter-appletv".to_string(),
                    rule_name: "mdns-appletv-airplay".to_string(),
                    display_name: "Apple TV (AirPlay)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_airplay._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::from([(
                        "model".to_string(),
                        "appletv".to_string(),
                    )]),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-appletv".to_string(),
                    rule_name: "mdns-appletv-companion-link".to_string(),
                    display_name: "Apple TV (Companion Link)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_companion-link._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::from([(
                        "model".to_string(),
                        "appletv".to_string(),
                    )]),
                },
                // Roku's External Control Protocol search target. It is Roku's own `ST`, so it
                // identifies the vendor on its own and needs no header alongside it.
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "ssdp-roku-ecp".to_string(),
                    display_name: "Roku Television (ECP)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("roku:ecp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // LG webOS. `_lg-smartshare._tcp` is LG's own media service, so the service type
                // identifies the vendor on its own.
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "mdns-lg-webos".to_string(),
                    display_name: "LG webOS Television".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_lg-smartshare._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // A webOS television's SSDP announcement uses the generic DLNA MediaRenderer
                // target, which says nothing about who made the device. The `USN` prefix is what
                // the adapter's own classifier requires before it will name an LG, and a
                // catalog `instance_prefix` matches the SSDP `USN`, so this rule is that same
                // condition expressed declaratively. A MediaRenderer with no such `USN` is
                // deliberately left unattributed.
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "ssdp-lg-webos".to_string(),
                    display_name: "LG webOS Television (UPnP)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("urn:schemas-upnp-org:device:MediaRenderer:1".to_string()),
                    instance_prefix: Some("uuid:lg-".to_string()),
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Samsung Tizen. `_samsungmsf._tcp` is Samsung's Multi-Screen Framework remote
                // service, so the service type identifies the vendor on its own.
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "mdns-samsung-tizen".to_string(),
                    display_name: "Samsung Tizen Television".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_samsungmsf._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Samsung's own SSDP device types. Both are vendor-namespaced, so each names the
                // vendor without needing a `USN` prefix alongside it.
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "ssdp-samsung-tizen-remote".to_string(),
                    display_name: "Samsung Tizen Television (RemoteControlReceiver)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some(
                        "urn:samsung.com:device:RemoteControlReceiver:1".to_string(),
                    ),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "ssdp-samsung-tizen-main-tv".to_string(),
                    display_name: "Samsung Tizen Television (MainTVServer2)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("urn:samsung.com:device:MainTVServer2:1".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Sony Bravia. Sony's three local services are vendor-namespaced search targets,
                // so each identifies a Bravia on its own; no `USN` prefix is required. Sony
                // publishes no vendor mDNS service type for a television, so no mDNS rule is
                // declared rather than declaring one that could never match.
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "ssdp-sony-bravia-scalar".to_string(),
                    display_name: "Sony Bravia Television (ScalarWebAPI)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("urn:schemas-sony-com:service:ScalarWebAPI:1".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "ssdp-sony-bravia-ircc".to_string(),
                    display_name: "Sony Bravia Television (IRCC)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("urn:schemas-sony-com:service:IRCC:1".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-tv".to_string(),
                    rule_name: "ssdp-sony-bravia-video-screen".to_string(),
                    display_name: "Sony Bravia Television (VideoScreen)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("urn:schemas-sony-com:service:VideoScreen:1".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // UniFi OS console. Both rules are **unverified hints**: the authoritative
                // Ubiquiti fingerprint is a UDP/TCP port 10001 discovery probe, which is neither
                // mDNS nor SSDP and therefore cannot be expressed as a catalog rule at all. An
                // operator who does not see a candidate configures the console address directly.
                CatalogRule {
                    adapter_id: "wrath-adapter-unifi".to_string(),
                    rule_name: "mdns-unifi-console".to_string(),
                    display_name: "UniFi OS Console (unverified: configure the address)"
                        .to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_https._tcp".to_string()),
                    instance_prefix: Some("unifi".to_string()),
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-unifi".to_string(),
                    rule_name: "ssdp-unifi-console".to_string(),
                    display_name: "UniFi OS Console (unverified: configure the address)"
                        .to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("upnp:rootdevice".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::from([(
                        "server".to_string(),
                        "ubiquiti".to_string(),
                    )]),
                },
                // Passive Bluetooth Low Energy. No sensor this adapter decodes announces over
                // mDNS or SSDP: a BTHome, RuuviTag, SwitchBot or MiBeacon device is found by
                // listening for its advertisements, so a rule for one could never match. The one
                // rule that can match is a *source*, not a sensor: an ESPHome node running the
                // Bluetooth Proxy component republishes the advertisements it hears. It overlaps
                // by design with `mdns-esphomelib`, and which adapter a host acts on is the
                // host's decision.
                CatalogRule {
                    adapter_id: "wrath-adapter-ble".to_string(),
                    rule_name: "mdns-ble-proxy".to_string(),
                    display_name: "ESPHome Bluetooth Proxy (BLE advertisement source)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_esphomelib._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Wave 3 local adapters.
                //
                // Two of the seven declare no fingerprint at all, and a rule that could never
                // match would only tell a host this adapter owns a service nobody announced:
                //
                // - `wrath-adapter-tuya` is found on its own UDP surface (plaintext on 6666,
                //   encrypted on 6667, a solicitation answered on 7000), which is neither mDNS
                //   nor SSDP and therefore cannot be expressed here.
                // - `wrath-adapter-irrigation` is identified by probing the controller's own
                //   status document, so an announcement would be redundant.
                //
                // The remaining five ship the fingerprints below.
                //
                // Enphase Envoy / IQ Gateway. `_enphase-envoy._tcp` is confirmed by an observed
                // Zeroconf capture and by two independent integrations, so the service type is
                // the whole fingerprint and no TXT key is required. No SSDP rule: none of the
                // three solar dialects is known to announce over UPnP.
                CatalogRule {
                    adapter_id: "wrath-adapter-solar".to_string(),
                    rule_name: "mdns-enphase-envoy".to_string(),
                    display_name: "Local solar and energy meter".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_enphase-envoy._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // OpenEVSE WiFi gateway. `_openevse._tcp` is announced by the firmware itself,
                // so the service type is authoritative. OCPP 1.6J has no discovery mechanism at
                // all, so no rule may claim it.
                CatalogRule {
                    adapter_id: "wrath-adapter-ev".to_string(),
                    rule_name: "mdns-openevse".to_string(),
                    display_name: "OpenEVSE / OCPP 1.6J EV charger".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_openevse._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // The same gateway also advertises `_http._tcp`. The service type is verified but
                // keying on an instance name that starts with `openevse` is inferred from the
                // hostname convention, so this rule is a weaker hint than `mdns-openevse` and is
                // kept separate so a host can weight it differently. The instance prefix is what
                // stops it from attributing every HTTP service on the LAN.
                CatalogRule {
                    adapter_id: "wrath-adapter-ev".to_string(),
                    rule_name: "mdns-http-openevse".to_string(),
                    display_name: "OpenEVSE / OCPP 1.6J EV charger (inferred: confirm the address)"
                        .to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_http._tcp".to_string()),
                    instance_prefix: Some("openevse".to_string()),
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Frigate NVR and Reolink cameras. **All three rules are unverified hints:**
                // neither vendor documents an mDNS or SSDP announcement, and Reolink's
                // authoritative fingerprint is ONVIF WS-Discovery, which no catalog rule can
                // express. An operator configures the address directly.
                CatalogRule {
                    adapter_id: "wrath-adapter-frigate".to_string(),
                    rule_name: "mdns-frigate-nvr".to_string(),
                    display_name: "Frigate NVR (unverified: configure the address)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_http._tcp".to_string()),
                    instance_prefix: Some("frigate".to_string()),
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-frigate".to_string(),
                    rule_name: "mdns-reolink-camera".to_string(),
                    display_name: "Reolink camera or NVR (unverified: configure the address)"
                        .to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_rtsp._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::from([(
                        "model".to_string(),
                        "reolink".to_string(),
                    )]),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-frigate".to_string(),
                    rule_name: "ssdp-reolink-camera".to_string(),
                    display_name: "Reolink camera or NVR (unverified: configure the address)"
                        .to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("upnp:rootdevice".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::from([(
                        "server".to_string(),
                        "reolink".to_string(),
                    )]),
                },
                // Network UPS Tools data server. `_upsd._tcp` is the service type NUT's own
                // scanner browses, so the service type alone is the fingerprint and no TXT key is
                // required: a server that publishes without `device_list` is still worth probing.
                // mDNS is a build-time option in NUT (`--with-avahi`), so a match is a hint and
                // an operator configures the address when passive discovery finds nothing. NUT
                // speaks no SSDP, so no SSDP rule is declared.
                CatalogRule {
                    adapter_id: "wrath-adapter-ups".to_string(),
                    rule_name: "mdns-nut-upsd".to_string(),
                    display_name: "NUT UPS Server".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_upsd._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Valetudo robot vacuum. **Both rules are unverified hints:** Valetudo is not
                // documented to run an mDNS responder or to answer `M-SEARCH`, so a robot may
                // never appear through either. The authoritative fingerprint is the protocol
                // itself (`GET /api/v2/robot/state`), which no catalog rule can express.
                CatalogRule {
                    adapter_id: "wrath-adapter-vacuum".to_string(),
                    rule_name: "mdns-valetudo".to_string(),
                    display_name: "Valetudo Robot Vacuum (unverified: configure the address)"
                        .to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_valetudo._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-vacuum".to_string(),
                    rule_name: "ssdp-valetudo".to_string(),
                    display_name: "Valetudo Robot Vacuum (unverified: configure the address)"
                        .to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: None,
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::from([(
                        "server".to_string(),
                        "valetudo".to_string(),
                    )]),
                },
                // Sonoff LAN / eWeLink DIY devices announce `_ewelink._tcp` locally. The
                // service type is the whole fingerprint the adapter's discovery module reads;
                // the adapter still confirms a candidate by polling it on HTTP 8081.
                CatalogRule {
                    adapter_id: "wrath-adapter-sonoff".to_string(),
                    rule_name: "mdns-ewelink".to_string(),
                    display_name: "Sonoff LAN / eWeLink DIY".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_ewelink._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Bambu Lab printers announce `_bambu._tcp` on newer firmware and answer an
                // SSDP search for their own device type. Both are hints: the serial and LAN
                // access code are not in either announcement, so the adapter must confirm a
                // candidate on the printer's MQTT broker.
                CatalogRule {
                    adapter_id: "wrath-adapter-bambu".to_string(),
                    rule_name: "mdns-bambu".to_string(),
                    display_name: "Bambu Lab 3D Printer".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_bambu._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-bambu".to_string(),
                    rule_name: "ssdp-bambu-printer".to_string(),
                    display_name: "Bambu Lab 3D Printer (SSDP)".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Ssdp,
                    service_type: Some("urn:bambulab-com:device:3dprinter:1".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                // Midea LAN air conditioners are discussed under `_midea._tcp`; Venstar
                // controllers are marketed as ColorTouch/Explorer. Neither vendor publishes a
                // confirmed TXT schema, so these are address hints, not proof.
                CatalogRule {
                    adapter_id: "wrath-adapter-hvac".to_string(),
                    rule_name: "mdns-midea-ac".to_string(),
                    display_name: "Midea / MrCool / Carrier LAN Air Conditioner".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_midea._tcp".to_string()),
                    instance_prefix: None,
                    properties_equals: BTreeMap::new(),
                    properties_contains: BTreeMap::new(),
                },
                CatalogRule {
                    adapter_id: "wrath-adapter-hvac".to_string(),
                    rule_name: "mdns-venstar-thermostat".to_string(),
                    display_name: "Venstar ColorTouch / Explorer Thermostat".to_string(),
                    third_party: false,
                    transport: DiscoveryTransport::Mdns,
                    service_type: Some("_venstar._tcp".to_string()),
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

    /// Concrete PTR questions only. Instance and TXT conditions apply to replies.
    pub fn mdns_browse_services(&self) -> Vec<String> {
        let mut services: Vec<_> = self
            .rules
            .iter()
            .filter(|rule| rule.transport == DiscoveryTransport::Mdns)
            .filter_map(|rule| rule.service_type.as_deref())
            .map(normalize_service_type)
            .filter(|name| !name.is_empty() && !name.contains('*'))
            .map(|name| format!("{name}.local"))
            .collect();
        services.sort_unstable();
        services.dedup();
        services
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
        assert_eq!(hap[0].adapter_id, "wrath-adapter-homekit");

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
        assert_eq!(wled[1].adapter_id, "wrath-adapter-wled");
        assert!(!wled[1].third_party);
    }

    #[test]
    fn browse_services_keep_existing_types_and_normalize_exact_mdns_rules_once() {
        let mut catalog = DiscoveryCatalog::default_builtin();
        let types = [None, Some("_example*"), Some("_EXAMPLE._tcp.LOCAL."), Some("_example._tcp")];
        for service in types {
            catalog.add_rule(CatalogRule {
                service_type: service.map(str::to_string),
                ..catalog.rules[0].clone()
            });
        }
        let services = catalog.mdns_browse_services();
        assert!(services.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(services.iter().all(|name| name.starts_with('_') && !name.contains('*')));
        assert!(services.iter().any(|name| name == "_example._tcp.local"));
        for service in crate::DEFAULT_MDNS_BROWSE_SERVICES {
            assert!(services.iter().any(|name| name == service), "{service}");
        }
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
        assert_eq!(sonos[0].adapter_id, "wrath-adapter-sonos");

        // WLED: mDNS `_wled._tcp`, matched with or without a trailing `.local.`.
        for observed in ["_wled._tcp", "_wled._tcp.local."] {
            let wled = catalog.match_service(
                DiscoveryTransport::Mdns,
                observed,
                "desk-led._wled._tcp.local.",
                &empty,
            );
            assert_eq!(wled.len(), 1, "unexpected matches for {observed}");
            assert_eq!(wled[0].adapter_id, "wrath-adapter-wled");
        }

        // LIFX: mDNS `_lifx._udp`.
        let lifx = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_lifx._udp.local.",
            "kitchen-lamp._lifx._udp.local.",
            &empty,
        );
        assert_eq!(lifx.len(), 1);
        assert_eq!(lifx[0].adapter_id, "wrath-adapter-lifx");

        // TP-Link: mDNS `_tplink._tcp`, and deliberately no SSDP claim.
        let tplink = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_tplink._tcp.local.",
            "bench-plug._tplink._tcp.local.",
            &empty,
        );
        assert_eq!(tplink.len(), 1);
        assert_eq!(tplink[0].adapter_id, "wrath-adapter-tplink");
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
        assert_eq!(ids, vec!["wrath-adapter-mqtt", "wrath-adapter-zigbee"]);
        assert!(broker
            .iter()
            .all(|matched| matched.rule_name != "mdns-zigbee2mqtt-broker"
                || matched.display_name.contains("confirm over MQTT")));
    }

    #[test]
    fn builtin_rules_cover_the_wave_two_local_adapters() {
        let catalog = DiscoveryCatalog::default_builtin();
        let empty = BTreeMap::new();

        // Apple TV: `_airplay._tcp` and `_companion-link._tcp` are attributed only when the
        // `model` TXT word names an Apple TV, because the service types alone are shared with
        // every other AirPlay 2 receiver and with HomePod, iPad and Mac.
        let apple_tv = BTreeMap::from([("model".to_string(), "AppleTV6,2".to_string())]);
        for service in ["_airplay._tcp.local.", "_companion-link._tcp.local."] {
            let matched = catalog.match_service(
                DiscoveryTransport::Mdns,
                service,
                "Living Room._airplay._tcp.local.",
                &apple_tv,
            );
            assert_eq!(matched.len(), 1, "unexpected matches for {service}");
            assert_eq!(matched[0].adapter_id, "wrath-adapter-appletv");
        }

        let speaker = BTreeMap::from([("model".to_string(), "AudioAccessory5,1".to_string())]);
        assert!(catalog
            .match_service(
                DiscoveryTransport::Mdns,
                "_airplay._tcp.local.",
                "Kitchen._airplay._tcp.local.",
                &speaker,
            )
            .is_empty());
        assert!(catalog
            .match_service(
                DiscoveryTransport::Mdns,
                "_airplay._tcp.local.",
                "Kitchen._airplay._tcp.local.",
                &empty,
            )
            .is_empty());

        // Google Cast is matched by the pre-existing `mdns-googlecast` rule, and by exactly
        // one rule: a second fingerprint for the same service type would be a duplicate.
        let cast = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_googlecast._tcp.local.",
            "abc123._googlecast._tcp.local.",
            &empty,
        );
        assert_eq!(cast.len(), 1, "{cast:?}");
        assert_eq!(cast[0].adapter_id, "wrath-adapter-cast");
        assert_eq!(cast[0].rule_name, "mdns-googlecast");

        // Roku: SSDP `roku:ecp`.
        let roku = catalog.match_service(
            DiscoveryTransport::Ssdp,
            "roku:ecp",
            "uuid:roku:ecp:00000000",
            &empty,
        );
        assert_eq!(roku.len(), 1);
        assert_eq!(roku[0].adapter_id, "wrath-adapter-tv");
        assert_eq!(roku[0].rule_name, "ssdp-roku-ecp");

        // LG webOS: the vendor mDNS service, and the generic MediaRenderer target only when the
        // `USN` names LG.
        let lg = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_lg-smartshare._tcp.local.",
            "Living Room._lg-smartshare._tcp.local.",
            &empty,
        );
        assert_eq!(lg.len(), 1);
        assert_eq!(lg[0].rule_name, "mdns-lg-webos");

        let lg_upnp = catalog.match_service(
            DiscoveryTransport::Ssdp,
            "urn:schemas-upnp-org:device:MediaRenderer:1",
            "uuid:LG-00000000::urn:schemas-upnp-org:device:MediaRenderer:1",
            &empty,
        );
        assert_eq!(lg_upnp.len(), 1, "{lg_upnp:?}");
        assert_eq!(lg_upnp[0].rule_name, "ssdp-lg-webos");
        assert!(catalog
            .match_service(
                DiscoveryTransport::Ssdp,
                "urn:schemas-upnp-org:device:MediaRenderer:1",
                "uuid:00000000-0000-0000-0000-000000000000::urn:schemas-upnp-org:device:MediaRenderer:1",
                &empty,
            )
            .is_empty());

        // Samsung Tizen and Sony Bravia: vendor-namespaced records, one match each.
        for (service_type, rule_name) in [
            ("_samsungmsf._tcp.local.", "mdns-samsung-tizen"),
            (
                "urn:samsung.com:device:RemoteControlReceiver:1",
                "ssdp-samsung-tizen-remote",
            ),
            (
                "urn:samsung.com:device:MainTVServer2:1",
                "ssdp-samsung-tizen-main-tv",
            ),
            (
                "urn:schemas-sony-com:service:ScalarWebAPI:1",
                "ssdp-sony-bravia-scalar",
            ),
            (
                "urn:schemas-sony-com:service:IRCC:1",
                "ssdp-sony-bravia-ircc",
            ),
            (
                "urn:schemas-sony-com:service:VideoScreen:1",
                "ssdp-sony-bravia-video-screen",
            ),
        ] {
            let transport = if service_type.starts_with("urn:") {
                DiscoveryTransport::Ssdp
            } else {
                DiscoveryTransport::Mdns
            };
            let matched = catalog.match_service(
                transport,
                service_type,
                "uuid:00000000::announcement",
                &empty,
            );
            assert_eq!(matched.len(), 1, "unexpected matches for {service_type}");
            assert_eq!(matched[0].adapter_id, "wrath-adapter-tv");
            assert_eq!(matched[0].rule_name, rule_name);
        }

        // UniFi: both fingerprints are hints, and the display name says so.
        let unifi = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_https._tcp.local.",
            "unifi.local._https._tcp.local.",
            &empty,
        );
        assert_eq!(unifi.len(), 1, "{unifi:?}");
        assert_eq!(unifi[0].adapter_id, "wrath-adapter-unifi");
        assert!(unifi[0].display_name.contains("unverified"));

        let unifi_ssdp = catalog.match_service(
            DiscoveryTransport::Ssdp,
            "upnp:rootdevice",
            "uuid:unifi-console::upnp:rootdevice",
            &BTreeMap::from([("server".to_string(), "Linux/5.4 Ubiquiti/1.0".to_string())]),
        );
        assert_eq!(unifi_ssdp.len(), 1, "{unifi_ssdp:?}");
        assert_eq!(unifi_ssdp[0].adapter_id, "wrath-adapter-unifi");
        assert!(unifi_ssdp[0].display_name.contains("unverified"));

        // BLE: the only rule a passive decoder can match is a source, and it overlaps with the
        // ESPHome rule by design.
        let proxy = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_esphomelib._tcp.local.",
            "garage-relay._esphomelib._tcp.local.",
            &empty,
        );
        let ids: Vec<&str> = proxy
            .iter()
            .map(|matched| matched.adapter_id.as_str())
            .collect();
        assert_eq!(ids, vec!["wrath-adapter-ble", "wrath-adapter-esphome"]);
    }

    #[test]
    fn builtin_rules_cover_the_wave_three_local_adapters() {
        let catalog = DiscoveryCatalog::default_builtin();
        let empty = BTreeMap::new();

        // Tuya and irrigation declare no passive fingerprint at all: neither can be expressed as
        // an mDNS or SSDP rule, so no rule may claim them.
        for adapter_id in ["wrath-adapter-tuya", "wrath-adapter-irrigation"] {
            assert!(
                !catalog
                    .rules
                    .iter()
                    .any(|rule| rule.adapter_id == adapter_id),
                "{adapter_id} must declare no catalog rule"
            );
        }

        // Enphase Envoy: the service type is the whole fingerprint, and the unconfirmed
        // SolarEdge service type is deliberately absent.
        let envoy = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_enphase-envoy._tcp.local.",
            "envoy-1234._enphase-envoy._tcp.local.",
            &empty,
        );
        assert_eq!(envoy.len(), 1, "{envoy:?}");
        assert_eq!(envoy[0].adapter_id, "wrath-adapter-solar");
        assert_eq!(envoy[0].rule_name, "mdns-enphase-envoy");
        assert!(catalog
            .match_service(
                DiscoveryTransport::Mdns,
                "_solaredge-modbus._tcp.local.",
                "inverter._solaredge-modbus._tcp.local.",
                &empty,
            )
            .is_empty());

        // OpenEVSE: the authoritative service type, plus the weaker `_http._tcp` rule that only
        // attributes an instance whose name starts with `openevse`.
        let openevse = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_openevse._tcp.local.",
            "openevse-abcd._openevse._tcp.local.",
            &empty,
        );
        assert_eq!(openevse.len(), 1, "{openevse:?}");
        assert_eq!(openevse[0].adapter_id, "wrath-adapter-ev");
        assert_eq!(openevse[0].rule_name, "mdns-openevse");

        let openevse_http = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_http._tcp.local.",
            "openevse-abcd._http._tcp.local.",
            &empty,
        );
        assert_eq!(openevse_http.len(), 1, "{openevse_http:?}");
        assert_eq!(openevse_http[0].rule_name, "mdns-http-openevse");

        // An unrelated HTTP service is attributed to neither OpenEVSE nor Frigate.
        assert!(catalog
            .match_service(
                DiscoveryTransport::Mdns,
                "_http._tcp.local.",
                "printer._http._tcp.local.",
                &empty,
            )
            .is_empty());

        // Frigate and Reolink: three unverified hints, each marked as such.
        let frigate = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_http._tcp.local.",
            "frigate._http._tcp.local.",
            &empty,
        );
        assert_eq!(frigate.len(), 1, "{frigate:?}");
        assert_eq!(frigate[0].adapter_id, "wrath-adapter-frigate");
        assert_eq!(frigate[0].rule_name, "mdns-frigate-nvr");
        assert!(frigate[0].display_name.contains("unverified"));

        let reolink = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_rtsp._tcp.local.",
            "front-door._rtsp._tcp.local.",
            &BTreeMap::from([("model".to_string(), "Reolink RLC-810A".to_string())]),
        );
        assert_eq!(reolink.len(), 1, "{reolink:?}");
        assert_eq!(reolink[0].rule_name, "mdns-reolink-camera");

        // An RTSP service that names another model is deliberately left unattributed.
        assert!(catalog
            .match_service(
                DiscoveryTransport::Mdns,
                "_rtsp._tcp.local.",
                "front-door._rtsp._tcp.local.",
                &BTreeMap::from([("model".to_string(), "SomeOtherCamera".to_string())]),
            )
            .is_empty());

        let reolink_ssdp = catalog.match_service(
            DiscoveryTransport::Ssdp,
            "upnp:rootdevice",
            "uuid:reolink-001::upnp:rootdevice",
            &BTreeMap::from([("server".to_string(), "Reolink/1.0".to_string())]),
        );
        assert_eq!(reolink_ssdp.len(), 1, "{reolink_ssdp:?}");
        assert_eq!(reolink_ssdp[0].rule_name, "ssdp-reolink-camera");

        // NUT: the service type alone, with no TXT key required.
        let ups = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_upsd._tcp.local.",
            "nut._upsd._tcp.local.",
            &empty,
        );
        assert_eq!(ups.len(), 1, "{ups:?}");
        assert_eq!(ups[0].adapter_id, "wrath-adapter-ups");
        assert_eq!(ups[0].rule_name, "mdns-nut-upsd");

        // Valetudo: one mDNS rule and one SSDP rule, both unverified hints.
        let valetudo = catalog.match_service(
            DiscoveryTransport::Mdns,
            "_valetudo._tcp.local.",
            "robot._valetudo._tcp.local.",
            &empty,
        );
        assert_eq!(valetudo.len(), 1, "{valetudo:?}");
        assert_eq!(valetudo[0].adapter_id, "wrath-adapter-vacuum");
        assert_eq!(valetudo[0].rule_name, "mdns-valetudo");
        assert!(valetudo[0].display_name.contains("unverified"));

        let valetudo_ssdp = catalog.match_service(
            DiscoveryTransport::Ssdp,
            "upnp:rootdevice",
            "uuid:valetudo-001::upnp:rootdevice",
            &BTreeMap::from([("server".to_string(), "Valetudo/2024.01".to_string())]),
        );
        assert_eq!(valetudo_ssdp.len(), 1, "{valetudo_ssdp:?}");
        assert_eq!(valetudo_ssdp[0].rule_name, "ssdp-valetudo");
    }

    #[test]
    fn builtin_rules_cover_the_wave_five_local_adapters() {
        let catalog = DiscoveryCatalog::default_builtin();
        let empty = BTreeMap::new();

        for (transport, service_type, adapter_id, rule_name) in [
            (
                DiscoveryTransport::Mdns,
                "_ewelink._tcp.local.",
                "wrath-adapter-sonoff",
                "mdns-ewelink",
            ),
            (
                DiscoveryTransport::Mdns,
                "_bambu._tcp.local.",
                "wrath-adapter-bambu",
                "mdns-bambu",
            ),
            (
                DiscoveryTransport::Ssdp,
                "urn:bambulab-com:device:3dprinter:1",
                "wrath-adapter-bambu",
                "ssdp-bambu-printer",
            ),
            (
                DiscoveryTransport::Mdns,
                "_midea._tcp.local.",
                "wrath-adapter-hvac",
                "mdns-midea-ac",
            ),
            (
                DiscoveryTransport::Mdns,
                "_venstar._tcp.local.",
                "wrath-adapter-hvac",
                "mdns-venstar-thermostat",
            ),
        ] {
            let matched = catalog.match_service(transport, service_type, service_type, &empty);
            assert_eq!(matched.len(), 1, "{service_type}: {matched:?}");
            assert_eq!(matched[0].adapter_id, adapter_id);
            assert_eq!(matched[0].rule_name, rule_name);
        }

        // Nest, Meross, Govee and WiZ declare no passive mDNS/SSDP fingerprint: the first is
        // cloud-only, and the others are found by their own protocol probe.
        for adapter_id in [
            "wrath-adapter-nest",
            "wrath-adapter-meross",
            "wrath-adapter-govee",
            "wrath-adapter-wiz",
        ] {
            assert!(
                !catalog
                    .rules
                    .iter()
                    .any(|rule| rule.adapter_id == adapter_id),
                "{adapter_id} must declare no catalog rule"
            );
        }
    }

    #[test]
    fn no_builtin_rule_is_declared_twice() {
        let catalog = DiscoveryCatalog::default_builtin();
        let mut seen: Vec<(&str, &str)> = Vec::new();
        for rule in &catalog.rules {
            let key = (rule.adapter_id.as_str(), rule.rule_name.as_str());
            assert!(!seen.contains(&key), "duplicate rule {key:?}");
            seen.push(key);
        }

        // A rule name is also the identity a host reports and a third-party manifest may
        // collide with, so no two built-in rules may share one even across adapters.
        let mut names: Vec<&str> = Vec::new();
        for rule in &catalog.rules {
            assert!(
                !names.contains(&rule.rule_name.as_str()),
                "rule name '{}' is declared by more than one built-in rule",
                rule.rule_name
            );
            names.push(rule.rule_name.as_str());
        }
    }
}
