//! Built-in integrations claim nothing another one also claims, at the hub's default settings.
//!
//! Each integration is right on its own, so a conflict between two of them only shows when
//! both run on one hub. `tests/schema_definitions.rs` covers message definitions; this file
//! covers the other things two integrations could both claim:
//!
//! - device paths: every integration owns a path prefix, and two prefixes that are equal or
//!   nested would put two integrations' devices in one place;
//! - listening ports: two integrations listening on one port cannot both start;
//! - discovery rules: a device found on the network that two integrations' rules both match is
//!   offered to both.
//!
//! Every value is read from the integration or the hub itself (its default settings, its
//! public constants, the discovery catalog and its own matcher), never copied here.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use totem_adapter_discovery::{DiscoveryCatalog, DiscoveryTransport};
use totem_daemon::catalog;
use totem_daemon::config;

/// Every built-in integration's default device path prefix, by integration id.
fn owned_prefixes() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![
        ("ha_bridge", config::HaBridgeSection::default().owned_prefix),
        ("hue", config::HueSection::default().owned_prefix),
        ("lutron", config::LutronSection::default().owned_prefix),
        ("insteon", config::InsteonSection::default().owned_prefix),
        ("mqtt", config::MqttSection::default().owned_prefix),
        ("weather", config::WeatherSection::default().owned_prefix),
        ("aladdin", config::AladdinSection::default().owned_prefix),
        ("setup", config::SetupSection::default().owned_prefix),
        ("homekit_controller", config::HomeKitControllerSection::default().owned_prefix),
        ("http", config::HttpSection::default().owned_prefix),
        ("esphome", config::EsphomeSection::default().owned_prefix),
        ("zwave", config::ZwaveSection::default().owned_prefix),
        ("matter", config::MatterSection::default().owned_prefix),
        ("notify", config::NotifySection::default().owned_prefix),
        ("presence", config::PresenceSection::default().owned_prefix),
        ("energy", config::EnergySection::default().owned_prefix),
        ("backup", config::BackupSection::default().owned_prefix),
        ("diagnostics", config::DiagnosticsSection::default().owned_prefix),
        ("helpers", config::HelpersSection::default().owned_prefix),
        ("media", config::MediaSection::default().owned_prefix),
        ("lifx", config::LifxSection::default().owned_prefix),
        ("calendar", config::CalendarSection::default().owned_prefix),
        ("voice", config::VoiceSttSection::default().owned_prefix),
        ("voice", config::VoiceIntentSection::default().owned_prefix),
        ("voice", config::VoiceTtsSection::default().owned_prefix),
        ("powercalc", config::PowerCalcSection::default().owned_prefix),
        ("health", config::HealthSection::default().owned_prefix),
        ("nest", config::NestSection::default().owned_prefix),
        ("govee", config::GoveeSection::default().owned_prefix),
        ("wiz", config::WizSection::default().owned_prefix),
        ("adaptive_lighting", totem_adapter_adaptive_lighting::config::DEFAULT_OWNED_PREFIX.to_string()),
        ("appletv", totem_adapter_appletv::DEFAULT_OWNED_PREFIX.to_string()),
        ("ble", totem_adapter_ble::adapter::DEFAULT_OWNED_PREFIX.to_string()),
        ("cast", totem_adapter_cast::DEFAULT_OWNED_PREFIX.to_string()),
        ("room_presence", totem_adapter_room_presence::adapter::DEFAULT_OWNED_PREFIX.to_string()),
        ("scheduler", totem_adapter_scheduler::config::DEFAULT_OWNED_PREFIX.to_string()),
        ("sonos", totem_adapter_sonos::DEFAULT_OWNED_PREFIX.to_string()),
        ("tv", totem_adapter_tv::DEFAULT_OWNED_PREFIX.to_string()),
        ("unifi", totem_adapter_unifi::adapter::DEFAULT_OWNED_PREFIX.to_string()),
        ("ups", totem_adapter_ups::pure_codec::DEFAULT_PREFIX.to_string()),
        ("zigbee", totem_adapter_zigbee::adapter::DEFAULT_OWNED_PREFIX.to_string()),
    ]
    .into_iter()
    .map(|(id, prefix)| (id.to_string(), prefix))
    .collect();
    // An integration added one device at a time keeps each device under `/<id>/<name>`.
    for id in catalog::catalog_ids() {
        let per_device = catalog::spec(id)
            .is_some_and(|spec| spec.fields.iter().any(|field| field.key == "devices" && !field.items.is_empty()));
        if per_device {
            out.push((id.to_string(), format!("/{id}")));
        }
    }
    out
}

/// `true` when `inner` is `outer` or a path below it.
fn within(inner: &str, outer: &str) -> bool {
    let outer = outer.trim_end_matches('/');
    inner == outer || inner.starts_with(&format!("{outer}/"))
}

fn shared_prefixes(prefixes: &[(String, String)]) -> Vec<String> {
    let mut found = BTreeSet::new();
    for (a, pa) in prefixes {
        for (b, pb) in prefixes {
            if a < b && (within(pa, pb) || within(pb, pa)) {
                found.insert(format!("{a} ({pa}) and {b} ({pb})"));
            }
        }
    }
    found.into_iter().collect()
}

#[test]
fn no_two_integrations_own_the_same_device_paths() {
    let prefixes = owned_prefixes();
    assert!(prefixes.len() > 40, "the walk found only {} prefixes", prefixes.len());
    let found = shared_prefixes(&prefixes);
    assert!(found.is_empty(), "these integrations would mount devices in one place:\n{}", found.join("\n"));
}

#[test]
fn the_prefix_check_sees_nested_paths() {
    let prefixes = vec![
        ("presence".to_string(), "/presence".to_string()),
        ("room_presence".to_string(), "/presence/rooms".to_string()),
        ("tv".to_string(), "/tvs".to_string()),
        ("tv2".to_string(), "/tv".to_string()),
    ];
    assert_eq!(
        shared_prefixes(&prefixes),
        vec!["presence (/presence) and room_presence (/presence/rooms)".to_string()]
    );
}

/// Every fixed port an integration listens on by default, as (integration, protocol, port).
/// A port of 0 is picked by the system when the integration starts, so it never clashes.
fn listening_ports() -> Vec<(&'static str, &'static str, u16)> {
    let addr = |raw: &str| raw.parse::<SocketAddr>().expect("a socket address").port();
    vec![
        ("the hub", "tcp", config::DEFAULT_BIND_PORT),
        ("homekit", "tcp", config::HomeKitSection::default().bind_addr.port()),
        ("homekit", "tcp", addr(catalog::APPLE_HOME_BIND_ADDR)),
        ("federation", "tcp", config::FederationHubSection::default().bind_addr.port()),
        ("govee", "udp", addr(totem_adapter_govee::adapter::DEFAULT_BIND_ADDR)),
        ("lifx", "udp", addr(totem_adapter_lifx::adapter::DEFAULT_BIND_ADDR)),
        ("wiz", "udp", addr(totem_adapter_wiz::adapter::DEFAULT_BIND_ADDR)),
        ("sonos", "tcp", addr(&config::SonosSection::default().callback_bind)),
    ]
}

fn shared_ports(ports: &[(&'static str, &'static str, u16)]) -> Vec<String> {
    let mut by_port: BTreeMap<(&str, u16), BTreeSet<&str>> = BTreeMap::new();
    for (who, protocol, port) in ports {
        if *port != 0 {
            by_port.entry((protocol, *port)).or_default().insert(who);
        }
    }
    by_port
        .into_iter()
        .filter(|(_, owners)| owners.len() > 1)
        .map(|((protocol, port), owners)| format!("{protocol} {port}: {owners:?}"))
        .collect()
}

#[test]
fn no_two_integrations_listen_on_one_port() {
    let found = shared_ports(&listening_ports());
    assert!(found.is_empty(), "these integrations listen on the same port:\n{}", found.join("\n"));
}

#[test]
fn the_port_check_sees_a_shared_port() {
    let ports = [("a", "tcp", 8787), ("b", "tcp", 8787), ("c", "udp", 8787), ("d", "tcp", 0), ("e", "tcp", 0)];
    assert_eq!(shared_ports(&ports), vec!["tcp 8787: {\"a\", \"b\"}".to_string()]);
}

/// Devices two integrations' discovery rules both match, found by giving the real matcher the
/// plainest device each rule describes.
fn shared_discovery(catalog: &DiscoveryCatalog) -> Vec<String> {
    let mut found = BTreeSet::new();
    for rule in &catalog.rules {
        let service_type = rule.service_type.clone().unwrap_or_default();
        let service_type = service_type.trim_end_matches('*');
        let instance = rule.instance_prefix.clone().unwrap_or_else(|| "device".to_string());
        let mut properties = rule.properties_equals.clone();
        properties.extend(rule.properties_contains.clone());
        let matches = catalog.match_service(rule.transport, service_type, &instance, &properties);
        let integrations: BTreeSet<&str> = matches.iter().map(|m| m.adapter_id.as_str()).collect();
        if integrations.len() > 1 {
            found.insert(format!(
                "a device matching {} rule `{}` is offered to {integrations:?}",
                rule.adapter_id, rule.rule_name
            ));
        }
    }
    found.into_iter().collect()
}

/// Devices more than one integration's rules match on purpose, and why. Each must still be
/// matched by more than one integration, so this list only shrinks.
const OFFERED_TO_SEVERAL: &[(&str, &str)] = &[
    (
        "mdns-zigbee2mqtt-broker",
        "Zigbee2MQTT announces nothing of its own; any MQTT broker may have it behind, and the \
         hub confirms over MQTT before offering it as a Zigbee bridge",
    ),
    (
        "mdns-mqtt-broker",
        "the other half of the Zigbee2MQTT rule above",
    ),
    (
        "mdns-ble-proxy",
        "an ESPHome node that relays Bluetooth is both an ESPHome device and a Bluetooth source",
    ),
    (
        "mdns-esphomelib",
        "the other half of the Bluetooth relay rule above",
    ),
];

#[test]
fn no_found_device_is_offered_to_two_integrations() {
    let found = shared_discovery(&DiscoveryCatalog::default_builtin());
    let unexpected: Vec<&String> = found
        .iter()
        .filter(|line| !OFFERED_TO_SEVERAL.iter().any(|(rule, _)| line.contains(&format!("`{rule}`"))))
        .collect();
    assert!(
        unexpected.is_empty(),
        "these found devices would be offered to two integrations:\n{}",
        unexpected.iter().map(|l| l.as_str()).collect::<Vec<_>>().join("\n")
    );
    let gone: Vec<&str> = OFFERED_TO_SEVERAL
        .iter()
        .map(|(rule, _)| *rule)
        .filter(|rule| !found.iter().any(|line| line.contains(&format!("`{rule}`"))))
        .collect();
    assert!(gone.is_empty(), "these rules no longer overlap; remove them from OFFERED_TO_SEVERAL: {gone:?}");
}

#[test]
fn the_discovery_check_sees_two_rules_for_one_device() {
    let mut catalog = DiscoveryCatalog::default_builtin();
    let mut copy = catalog.rules[0].clone();
    copy.adapter_id = "totem-adapter-other".to_string();
    copy.rule_name = "copied".to_string();
    catalog.add_rule(copy);
    let found = shared_discovery(&catalog);
    assert!(!found.is_empty());
    assert!(matches!(catalog.rules[0].transport, DiscoveryTransport::Mdns | DiscoveryTransport::Ssdp));
}
