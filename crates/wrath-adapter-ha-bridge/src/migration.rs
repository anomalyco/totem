//! A migration inventory, without device control, configuration changes or template translation.

use std::collections::BTreeMap;

use serde::Serialize;
use wrath_adapter_config::{
    model::{validate_id, MAX_ROOMS},
    Room, RoomsConfig,
};
use wrath_adapter_sdk::layout::{check_name, same_name};

use crate::adapter::{RegistryFetch, RegistrySet};
use crate::{HaRegistryItem, HaSnapshot, HaStateObject};

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct HaMigrationReport {
    pub entity_count: usize,
    pub rooms: Vec<MigrationRoom>,
    pub unassigned_count: usize,
    pub platforms: Vec<PlatformCoverage>,
    pub checklist: Vec<RecreateItem>,
    pub rooms_toml: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct MigrationRoom {
    pub name: String,
    pub entity_count: usize,
    /// None when the area needs a different name or exceeds the hub's room limit.
    pub room_id: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct PlatformCoverage {
    pub platform: String,
    pub entity_count: usize,
    pub wrath_support: WrathSupport,
    pub integration_id: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum WrathSupport {
    Native,
    Plugin,
    BridgeOnly,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct RecreateItem {
    pub entity_id: String,
    pub friendly_name: String,
    /// HA may not report whether an automation is enabled.
    pub enabled: Option<bool>,
}

// Match known equivalents only. A platform match does not guarantee model support.
fn coverage(platform: &str) -> (WrathSupport, &'static str) {
    use WrathSupport::*;
    match platform {
        "lutron_caseta" | "lutron" => (Native, "lutron"),
        "zwave_js" => (Native, "zwave"),
        "zha" | "zigbee2mqtt" => (Native, "zigbee"),
        "aladdin_connect" => (Native, "aladdin"),
        "apple_tv" => (Native, "appletv"),
        "bambu_lab" => (Native, "bambu"),
        "govee_light_local" | "govee" => (Native, "govee"),
        "met" | "nws" | "weather" => (Native, "weather"),
        "hue" => (Native, "hue"),
        "insteon" => (Native, "insteon"),
        "matter" => (Native, "matter"),
        "mqtt" => (Native, "mqtt"),
        "esphome" => (Native, "esphome"),
        "sonos" => (Native, "sonos"),
        "unifi" | "unifiprotect" => (Native, "unifi"),
        "homekit_controller" => (Native, "homekit_controller"),
        "wiz" => (Native, "wiz"),
        "shelly" => (Native, "shelly"),
        "tplink" => (Native, "tplink"),
        "cast" => (Native, "cast"),
        "wled" => (Native, "wled"),
        "lifx" => (Native, "lifx"),
        "frigate" => (Native, "frigate"),
        "sun" => (Native, "sun"),
        "tuya" => (Native, "tuya"),
        "nest" => (Native, "nest"),
        "meross_lan" => (Native, "meross"),
        "sonoff" => (Native, "sonoff"),
        "ecobee" => (Plugin, "ecobee"),
        "overkiz" | "somfy" => (Plugin, "somfy-tahoma"),
        "ring" => (Plugin, "ring"),
        "yeelight" => (Plugin, "yeelight"),
        "nuki" => (Plugin, "nuki"),
        "came_connect" => (Plugin, "came-connect"),
        "govee_cloud" => (Plugin, "govee-cloud"),
        _ => (BridgeOnly, "ha_bridge"),
    }
}

fn recreate(entity: &HaRegistryItem, state: Option<&HaStateObject>) -> Option<RecreateItem> {
    let (domain, _) = entity.ha_id.split_once('.')?;
    if !matches!(domain, "automation" | "script" | "scene") {
        return None;
    }
    let friendly_name = [
        state.and_then(|s| s.attr_str("friendly_name")),
        entity.name.as_deref(),
        entity.original_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .find(|s| !s.trim().is_empty())
    .unwrap_or(&entity.ha_id);
    let enabled = if entity.disabled_by.is_some() {
        Some(false)
    } else if domain == "automation" {
        match state.map(|s| s.state.as_str()) {
            Some("on") => Some(true),
            Some("off") => Some(false),
            _ => None,
        }
    } else {
        // Script state means running, and scene state is its last activation time.
        Some(true)
    };
    Some(RecreateItem {
        entity_id: entity.ha_id.clone(),
        friendly_name: friendly_name.to_owned(),
        enabled,
    })
}

fn add_room(config: &mut RoomsConfig, area_id: String, name: &str) -> Option<String> {
    let name = check_name(name).ok()?;
    if config.rooms.len() == MAX_ROOMS
        || same_name(&name, "No room")
        || config.rooms.iter().any(|room| same_name(&name, &room.name))
    {
        return None;
    }
    // Retain stable HA area IDs even when the display name has no ASCII letters.
    // A reserved or invalid ID needs a fresh slug, never a replacement display name.
    let id = if validate_id(&area_id).is_ok() && config.room(&area_id).is_none() {
        area_id
    } else {
        (1..=MAX_ROOMS)
            .map(|n| format!("ha-area-{n}"))
            .find(|id| config.room(id).is_none())?
    };
    config.rooms.push(Room::new(&id, name));
    Some(id)
}

impl HaMigrationReport {
    /// Count the union of registered and live entities once, including disabled entries.
    /// Missing registries must never look like an empty home ready to export.
    pub fn plan(snapshot: HaSnapshot) -> Result<Self, &'static str> {
        let RegistryFetch::Complete {
            registry:
                RegistrySet {
                    mut areas,
                    devices,
                    entities: registry,
                },
            ..
        } = snapshot.registry
        else {
            return Err(
                "Couldn't read all Home Assistant registries. Check the token's permissions.",
            );
        };
        let devices = devices.into_iter().map(|d| (d.id.clone(), d)).collect();
        let mut entities: BTreeMap<_, _> =
            registry.into_iter().map(|e| (e.ha_id.clone(), e)).collect();
        let mut states = BTreeMap::new();
        for state in snapshot.states {
            entities
                .entry(state.ha_id.clone())
                .or_insert_with(|| HaRegistryItem {
                    ha_id: state.ha_id.clone(),
                    ..Default::default()
                });
            states.insert(state.ha_id.clone(), state);
        }

        let mut counts = BTreeMap::<&str, usize>::new();
        let mut platforms = BTreeMap::<&str, usize>::new();
        let mut checklist = Vec::new();
        for (id, entity) in &entities {
            if let Some(area) = entity.effective_area_id(&devices) {
                *counts.entry(area).or_default() += 1;
            }
            if let Some(item) = recreate(entity, states.get(id)) {
                checklist.push(item);
            } else {
                let platform = entity
                    .platform
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty());
                *platforms.entry(platform.unwrap_or("unknown")).or_default() += 1;
            }
        }
        let platforms = platforms
            .into_iter()
            .map(|(name, entity_count)| {
                let (wrath_support, integration_id) = coverage(name);
                PlatformCoverage {
                    platform: name.to_owned(),
                    entity_count,
                    wrath_support,
                    integration_id,
                }
            })
            .collect();

        areas.sort_by(|a, b| (&a.name, &a.area_id).cmp(&(&b.name, &b.area_id)));
        let mut config = RoomsConfig::default();
        let mut rooms = Vec::new();
        let mut unassigned_count = entities.len();
        for area in areas {
            let entity_count = counts.remove(area.area_id.as_str()).unwrap_or_default();
            unassigned_count -= entity_count;
            let room_id = add_room(&mut config, area.area_id, &area.name);
            rooms.push(MigrationRoom {
                name: area.name,
                entity_count,
                room_id,
            });
        }
        config
            .validate()
            .map_err(|_| "The area names can't be used in rooms.toml.")?;
        let rooms_toml = toml::to_string(&config).map_err(|_| "Couldn't prepare rooms.toml.")?;
        Ok(Self {
            entity_count: entities.len(),
            rooms,
            unassigned_count,
            platforms,
            checklist,
            rooms_toml,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HaAreaRecord, HaDeviceItem};
    use serde_json::json;

    #[test]
    fn platform_ids_match_the_catalog_and_plugin_manifests() {
        use WrathSupport::*;
        for (platform, id) in [
            ("lutron_caseta", "lutron"),
            ("apple_tv", "appletv"),
            ("zha", "zigbee"),
            ("zigbee2mqtt", "zigbee"),
            ("zwave_js", "zwave"),
            ("hue", "hue"),
            ("bambu_lab", "bambu"),
            ("aladdin_connect", "aladdin"),
        ] {
            assert_eq!(coverage(platform), (Native, id));
            assert!(wrath_routines::rooms::INTEGRATION_ROOMS
                .iter()
                .any(|(key, _)| *key == id));
        }
        assert_eq!(coverage("overkiz"), (Plugin, "somfy-tahoma"));
        assert_eq!(coverage("somfy"), coverage("overkiz"));
        assert_eq!(coverage("ring"), (Plugin, "ring"));
        assert_eq!(coverage("ecobee"), (Plugin, "ecobee"));
        assert_eq!(coverage("custom"), (BridgeOnly, "ha_bridge"));
    }

    fn fixture() -> HaSnapshot {
        HaSnapshot {
            registry: RegistryFetch::Complete {
                config: None,
                registry: RegistrySet {
                    areas: vec![
                        HaAreaRecord { area_id: "k".into(), name: "厨房".into() },
                        HaAreaRecord { area_id: "d".into(), name: "Café \"Sud\"".into() },
                        HaAreaRecord { area_id: "home".into(), name: "客厅".into() },
                    ],
                    devices: vec![HaDeviceItem {
                        id: "lamp".into(), area_id: Some("k".into()), name_by_user: None, name: None,
                    }],
                    entities: serde_json::from_value(json!([
                        {"entity_id":"light.lamp","platform":"hue","device_id":"lamp"},
                        {"entity_id":"sensor.battery","platform":"hue","device_id":"lamp","area_id":"d"},
                        {"entity_id":"scene.movie","disabled_by":"user","name":"Movie"},
                        {"entity_id":"automation.sunset","original_name":"Before rename"}
                    ])).unwrap(),
                },
            },
            states: vec![
                HaStateObject::new("light.lamp", "on", json!({})),
                HaStateObject::new("script.read", "off", json!({"friendly_name":"Read"})),
                HaStateObject::new("automation.sunset", "off", json!({"friendly_name":"Sunset"})),
                HaStateObject::new("automation.away", "on", json!({})),
                HaStateObject::new("sensor.custom", "42", json!({})),
            ],
        }
    }

    #[test]
    fn rooms_follow_entity_then_device_area_and_round_trip_as_hub_toml() {
        let report = HaMigrationReport::plan(fixture()).unwrap();
        let layout: wrath_routines::rooms::HomeLayout = toml::from_str(&report.rooms_toml).unwrap();
        assert_eq!(layout.rooms[1].name, "厨房");
        let config: RoomsConfig = toml::from_str(&report.rooms_toml).unwrap();
        config.validate().unwrap();
        let names: Vec<_> = config.rooms.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["Café \"Sud\"", "厨房", "客厅"]);
        assert_ne!(config.rooms[1].id, config.rooms[2].id);
        assert_eq!(
            report
                .rooms
                .iter()
                .map(|r| r.entity_count)
                .collect::<Vec<_>>(),
            [1, 1, 0]
        );
        assert_eq!(report.entity_count, 7);
        assert_eq!(report.unassigned_count, 5);
        assert_eq!(report.platforms[0].entity_count, 2);
        assert_eq!(report.platforms[1].platform, "unknown");
        let mut shuffled = fixture();
        let RegistryFetch::Complete { registry, .. } = &mut shuffled.registry else {
            unreachable!()
        };
        registry.areas.reverse();
        registry.entities.reverse();
        shuffled.states.reverse();
        assert_eq!(report, HaMigrationReport::plan(shuffled).unwrap());
    }

    #[test]
    fn checklist_includes_disabled_and_state_only_entities_without_confusing_idle_and_disabled() {
        let report = HaMigrationReport::plan(fixture()).unwrap();
        let items: Vec<_> = report
            .checklist
            .iter()
            .map(|item| (item.friendly_name.as_str(), item.enabled))
            .collect();
        assert_eq!(
            items,
            [
                ("automation.away", Some(true)),
                ("Sunset", Some(false)),
                ("Movie", Some(false)),
                ("Read", Some(true)),
            ]
        );
        assert!(HaMigrationReport::plan(HaSnapshot::default()).is_err());
    }
}
