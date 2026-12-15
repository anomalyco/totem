//! Project the live room layout onto the same bounded zone configuration used
//! for explicit paths. No bus operations or host state.

use crate::config::{
    AdaptiveLightingConfig, Capability, LightConfig, MAX_LIGHTS, MAX_LIGHTS_PER_ZONE,
};
use crate::reducer::{AdaptiveLightingState, BRIGHTNESS_SCHEMA_TAG, COLOR_TEMP_SCHEMA_TAG};
use std::collections::{BTreeMap, BTreeSet};
use wrath_adapter_sdk::layout::{self, same_name, HomeLayout};
use wrath_adapter_sdk::wrath_core::{PathGlob, ThingId, ThingRecord};

/// Bind a display name once to the room's stable id, so later renames keep the zone.
pub(crate) fn bind_rooms(config: &mut AdaptiveLightingConfig, layout: &HomeLayout) {
    for selector in config.zones.iter_mut().flat_map(|zone| &mut zone.rooms) {
        if layout.room(selector).is_some() {
            continue;
        }
        if let Some(room) = layout
            .rooms
            .iter()
            .find(|room| same_name(&room.name, selector))
        {
            selector.clone_from(&room.id);
        }
    }
}

pub(crate) type Mounts = BTreeMap<String, ThingId>;

pub(crate) fn select(
    config: &AdaptiveLightingConfig,
    layout: &HomeLayout,
    mut records: Vec<ThingRecord>,
    glob: &PathGlob,
) -> (AdaptiveLightingConfig, Mounts) {
    let mut selected = config.clone();
    let explicit: BTreeSet<_> = config
        .zones
        .iter()
        .flat_map(|z| z.lights.iter().map(|l| l.path.as_str()))
        .collect();
    let mut mounts = Mounts::new();
    records.sort_unstable_by(|a, b| a.primary_path.cmp(&b.primary_path));
    for record in records {
        if mounts.len() + explicit.len() >= MAX_LIGHTS {
            break;
        }
        let path = record.primary_path.as_str();
        if explicit.contains(path) || !glob.matches(&record.primary_path) {
            continue;
        }
        let accepts = |tag| record.schemas_accepted.iter().any(|s| s.as_str() == tag);
        let brightness = accepts(BRIGHTNESS_SCHEMA_TAG);
        let color_temp = accepts(COLOR_TEMP_SCHEMA_TAG);
        if !brightness && !color_temp {
            continue;
        }
        let placement = layout::place(path, record.owner.as_ref().map(|o| o.as_str()), layout);
        let Some(room) = placement.room else { continue };
        let Some(zone) = selected.zones.iter_mut().find(|z| {
            z.rooms.iter().any(|selector| {
                selector == &room.id
                    || (layout.room(selector).is_none() && same_name(selector, &room.name))
            })
        }) else {
            continue;
        };
        if zone.lights.len() >= MAX_LIGHTS_PER_ZONE {
            continue;
        }
        let capability = |supported| {
            if supported {
                Capability::Yes
            } else {
                Capability::No
            }
        };
        zone.lights.push(
            LightConfig::new(path)
                .with_brightness(capability(brightness))
                .with_color_temp(capability(color_temp)),
        );
        mounts.insert(path.to_owned(), record.thing_id);
    }
    (selected, mounts)
}

/// Manual overrides follow the same light through a move but never transfer
/// to replacement hardware mounted under a familiar path.
pub(crate) fn reconcile(
    state: &mut AdaptiveLightingState,
    old: &Mounts,
    new: &Mounts,
    config: &AdaptiveLightingConfig,
) {
    let mut by_id: BTreeMap<_, _> = old
        .iter()
        .filter_map(|(path, id)| state.lights.remove(path).map(|light| (*id, light)))
        .collect();
    for zone in &config.zones {
        for light in &zone.lights {
            if let Some(mut previous) = new.get(&light.path).and_then(|id| by_id.remove(id)) {
                previous.zone.clone_from(&zone.name);
                previous.path.clone_from(&light.path);
                state.lights.insert(light.path.clone(), previous);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ZoneConfig;
    use wrath_adapter_sdk::{
        schemas,
        wrath_core::{Path, PathTree},
    };

    #[test]
    fn mixed_selection_keeps_explicit_limits_and_follows_only_controllable_lights() {
        let tree = PathTree::new();
        let mut layout = HomeLayout::default();
        let room = layout::LayoutRoom {
            id: "office".into(),
            name: "Office".into(),
        };
        layout.rooms.push(room.clone());
        let mut zone = ZoneConfig::new(
            "desk",
            vec![LightConfig::new("/lights/task").with_color_temp(Capability::No)],
        );
        zone.rooms.push(room.id.clone());
        let config = AdaptiveLightingConfig::new("/adaptive").with_zone(zone);
        config.validate().unwrap();
        for (path, accepted) in [
            (
                "/lights/task",
                vec![schemas::brightness(), schemas::color_temp()],
            ),
            ("/lights/strip", vec![schemas::color_temp()]),
            ("/lights/plug", vec![schemas::switch()]),
            ("/other/lamp", vec![schemas::brightness()]),
        ] {
            tree.register(Path::new(path).unwrap(), vec![schemas::switch()], accepted)
                .unwrap();
            layout
                .device_rooms
                .insert(path.into(), Some(room.id.clone()));
        }
        let glob = PathGlob::new("/lights/**").unwrap();
        let (selected, old) = select(&config, &layout, tree.list(), &glob);
        let lights = &selected.zones[0].lights;
        assert_eq!(lights.len(), 2);
        assert_eq!(lights[0], config.zones[0].lights[0]);
        assert_eq!(lights[1].brightness, Capability::No);
        assert_eq!(lights[1].color_temp, Capability::Yes);
        let mut state = crate::AdaptiveLightingReducer::new(selected)
            .step(
                &AdaptiveLightingState::default(),
                crate::AdaptiveLightingInput::Init,
            )
            .0;
        state
            .lights
            .get_mut("/lights/strip")
            .unwrap()
            .manually_overridden = true;
        let renamed = "/lights/shelf";
        tree.rename(
            &Path::new("/lights/strip").unwrap(),
            Path::new(renamed).unwrap(),
        )
        .unwrap();
        layout
            .device_rooms
            .insert(renamed.into(), Some(room.id.clone()));
        let (selected, new) = select(&config, &layout, tree.list(), &glob);
        reconcile(&mut state, &old, &new, &selected);
        assert!(!state.lights.contains_key("/lights/strip"));
        assert!(state.lights[renamed].manually_overridden);
    }
}
