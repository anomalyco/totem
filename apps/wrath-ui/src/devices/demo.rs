//! One of every device kind for the demo home, with payloads in each integration's own shape.
//!
//! Names and values are invented. Nothing here is a real home, person, network or account.

use serde_json::{Value, json};

use crate::fixtures::FixtureBundle;
use crate::protocol::{
    Causality, Event, EventKind, Origin, Provenance, SafetyClass, SchemaDescriptor, ThingId,
    ThingRecord,
};

struct DemoDevice {
    path: &'static str,
    owner: &'static str,
    emitted: &'static [&'static str],
    accepted: &'static [&'static str],
    values: Vec<(&'static str, Value)>,
}

/// Paths the demo adds, so scenes and tests can refer to them by name.
pub mod paths {
    pub const ALARM: &str = "/home/hallway/alarm";
    pub const DOORBELL: &str = "/home/porch/doorbell";
    pub const FLOOR_LAMP: &str = "/home/den/floor-lamp";
    pub const TV: &str = "/home/den/television";
    pub const VACUUM: &str = "/home/den/robot-vacuum";
    pub const SPEAKER: &str = "/home/den/speaker";
    pub const SINK_LEAK: &str = "/home/laundry/sink-leak";
    pub const SMOKE: &str = "/home/hallway/smoke-alarm";
    pub const HALL_SENSOR: &str = "/home/hallway/hall-sensor";
    pub const FAN: &str = "/home/bedroom/ceiling-fan";
    pub const WINDOW: &str = "/home/bedroom/window";
    pub const UPSTAIRS: &str = "/home/bedroom/upstairs-thermostat";
    pub const BLINDS: &str = "/home/bedroom/blinds";
    pub const AIR: &str = "/home/bedroom/air-quality";
    pub const WASHER: &str = "/home/laundry/washer";
    pub const DRYER: &str = "/home/laundry/dryer-plug";
    pub const SPRINKLERS: &str = "/home/garden/sprinklers";
    pub const FRONT_LAWN: &str = "/home/garden/front-lawn";
    pub const BACK_BEDS: &str = "/home/garden/back-beds";
    pub const PATIO_LIGHTS: &str = "/home/garden/patio-lights";
    pub const AWNING: &str = "/home/garden/patio-awning";
    pub const DRIVEWAY: &str = "/home/porch/driveway-camera";
    pub const PRINTER: &str = "/home/workshop/printer";
    pub const NOZZLE: &str = "/home/workshop/nozzle-temperature";
    pub const BED: &str = "/home/workshop/bed-temperature";
    /// Directly under its integration, so it is in no room until the person moves it.
    pub const GUEST_MODE: &str = "/helpers/guest-mode";
    pub const PORCH_PLUG: &str = "/shelly/porch-plug";
}

fn devices() -> Vec<DemoDevice> {
    use paths::*;
    vec![
        DemoDevice {
            path: ALARM,
            owner: "/adapters/alarm",
            emitted: &["security_system@1", "alarm.event@1"],
            accepted: &["security_system.request@1", "alarm.control@1"],
            values: vec![(
                "security_system@1",
                json!({ "state": "disarmed", "target_state": "disarmed", "mode": "disarmed", "sequence": 12 }),
            )],
        },
        DemoDevice {
            path: DOORBELL,
            owner: "/adapters/unifi",
            emitted: &["camera.status@1", "doorbell.ring@1", "motion@1"],
            accepted: &[],
            values: vec![(
                "camera.status@1",
                json!({
                    "online": true, "motion_detected": false, "smart_detected": null,
                    "last_motion_at": "2026-12-01T18:02:00Z",
                    "last_ring_at": "2026-12-01T17:40:00Z",
                    "updated_at": "2026-12-01T18:44:00Z"
                }),
            )],
        },
        DemoDevice {
            path: FLOOR_LAMP,
            owner: "/adapters/lifx",
            emitted: &["switch@1", "brightness@1", "color_temp@1", "color@1"],
            accepted: &["switch@1", "brightness@1", "color_temp@1", "color@1"],
            values: vec![
                ("switch@1", json!({ "on": true })),
                ("brightness@1", json!({ "level": 0.6 })),
                ("color_temp@1", json!({ "kelvin": 2700 })),
                ("color@1", json!({ "hue": 30.0, "saturation": 0.0 })),
            ],
        },
        DemoDevice {
            path: TV,
            owner: "/adapters/tv",
            emitted: &["media_player@1", "tv@1"],
            accepted: &["media_player@1", "tv.request@1"],
            values: vec![
                (
                    "media_player@1",
                    json!({ "state": "paused", "muted": false, "volume": 0.24,
                            "title": "Coastlines", "app": "Films" }),
                ),
                (
                    "tv@1",
                    json!({
                        "on": true, "active_identifier": 1, "input_name": "Streaming box",
                        "level": 0.24,
                        "inputs": [
                            { "identifier": 1, "input_id": "hdmi1", "input_name": "Streaming box", "is_configured": true },
                            { "identifier": 2, "input_id": "hdmi2", "input_name": "Console", "is_configured": true },
                            { "identifier": 3, "input_id": "tv", "input_name": "Antenna", "is_configured": true }
                        ]
                    }),
                ),
            ],
        },
        DemoDevice {
            path: VACUUM,
            owner: "/adapters/vacuum",
            emitted: &["vacuum@1", "battery@1"],
            accepted: &["vacuum@1"],
            values: vec![
                (
                    "vacuum@1",
                    json!({ "state": "docked", "fan_speed": "standard", "segments": ["1", "2", "3"], "error_code": "none" }),
                ),
                ("battery@1", json!({ "level": 100.0, "low": false, "charging": false })),
            ],
        },
        DemoDevice {
            path: SPEAKER,
            owner: "/adapters/sonos",
            emitted: &["media_player@1"],
            accepted: &["media_player@1"],
            values: vec![(
                "media_player@1",
                json!({ "state": "playing", "muted": false, "volume": 0.35,
                        "title": "Morning Light", "artist": "The Harbour Trio" }),
            )],
        },
        DemoDevice {
            path: SINK_LEAK,
            owner: "/adapters/zigbee",
            emitted: &["leak@1", "battery@1"],
            accepted: &[],
            values: vec![
                ("leak@1", json!({ "detected": false })),
                ("battery@1", json!({ "level": 12.0, "low": true })),
            ],
        },
        DemoDevice {
            path: SMOKE,
            owner: "/adapters/zigbee",
            emitted: &["smoke@1", "co@1", "battery@1"],
            accepted: &[],
            values: vec![
                ("smoke@1", json!({ "detected": false })),
                ("co@1", json!({ "detected": false, "level": 0.0 })),
                ("battery@1", json!({ "level": 91.0, "low": false })),
            ],
        },
        DemoDevice {
            path: HALL_SENSOR,
            owner: "/adapters/zigbee",
            emitted: &["motion@1", "illuminance@1", "temperature@1"],
            accepted: &[],
            values: vec![
                ("motion@1", json!({ "detected": false })),
                ("illuminance@1", json!({ "lux": 140.0 })),
                ("temperature@1", json!({ "celsius": 20.6, "unit": "C" })),
            ],
        },
        DemoDevice {
            path: FAN,
            owner: "/adapters/tuya",
            emitted: &["fan@1"],
            accepted: &["fan@1"],
            values: vec![("fan@1", json!({ "on": true, "speed": 66.0 }))],
        },
        DemoDevice {
            path: WINDOW,
            owner: "/adapters/zigbee",
            emitted: &["contact@1", "battery@1"],
            accepted: &[],
            values: vec![
                ("contact@1", json!({ "contact": false, "open": true })),
                ("battery@1", json!({ "level": 78.0, "low": false })),
            ],
        },
        DemoDevice {
            path: UPSTAIRS,
            owner: "/adapters/nest",
            emitted: &["thermostat@1", "temperature@1", "humidity@1"],
            accepted: &["thermostat@1"],
            values: vec![(
                "thermostat@1",
                json!({ "mode": "heat_cool", "hvac_action": "off", "current_celsius": 22.0,
                        "humidity": 41.0, "heat_celsius": 19.0, "cool_celsius": 24.0, "online": true }),
            )],
        },
        DemoDevice {
            path: BLINDS,
            owner: "/adapters/tuya",
            emitted: &["blind@1"],
            accepted: &["blind@1"],
            values: vec![("blind@1", json!({ "position": 0.4 }))],
        },
        DemoDevice {
            path: AIR,
            owner: "/adapters/homekit-controller",
            emitted: &["air_quality@1", "co2@1"],
            accepted: &[],
            values: vec![
                ("air_quality@1", json!({ "quality": "good", "level": 2 })),
                ("co2@1", json!({ "detected": false, "level": 640.0 })),
            ],
        },
        DemoDevice {
            path: WASHER,
            owner: "/adapters/shelly",
            emitted: &["switch@1", "power@1", "energy@1"],
            accepted: &["switch@1"],
            values: vec![
                ("switch@1", json!({ "on": true })),
                ("power@1", json!({ "watts": 412.0, "volts": 230.0 })),
                ("energy@1", json!({ "kwh": 3.4 })),
            ],
        },
        DemoDevice {
            path: DRYER,
            owner: "/adapters/shelly",
            emitted: &["switch@1", "power@1"],
            accepted: &["switch@1"],
            values: Vec::new(),
        },
        DemoDevice {
            path: SPRINKLERS,
            owner: "/adapters/irrigation",
            emitted: &["irrigation.status@1"],
            accepted: &["irrigation.control@1"],
            values: vec![(
                "irrigation.status@1",
                json!({ "zones_running": 1, "zones_queued": 0, "enabled": true, "rain_delay": false }),
            )],
        },
        DemoDevice {
            path: FRONT_LAWN,
            owner: "/adapters/irrigation",
            emitted: &["valve@1"],
            accepted: &["valve@1", "valve.request@1"],
            values: vec![(
                "valve@1",
                json!({ "active": false, "in_use": false, "valve_type": "irrigation",
                        "remaining_duration_secs": 0, "on": false, "program_mode": "none",
                        "zone_name": "Front Lawn" }),
            )],
        },
        DemoDevice {
            path: BACK_BEDS,
            owner: "/adapters/irrigation",
            emitted: &["valve@1"],
            accepted: &["valve@1", "valve.request@1"],
            values: vec![(
                "valve@1",
                json!({ "active": true, "in_use": true, "valve_type": "irrigation",
                        "remaining_duration_secs": 420, "set_duration_secs": 600, "on": true,
                        "program_mode": "active", "zone_name": "Back Beds" }),
            )],
        },
        DemoDevice {
            path: PATIO_LIGHTS,
            owner: "/adapters/zigbee",
            emitted: &["switch@1", "availability@1"],
            accepted: &["switch@1"],
            values: vec![
                ("switch@1", json!({ "on": false })),
                ("availability@1", json!({ "status": "down" })),
            ],
        },
        DemoDevice {
            path: AWNING,
            owner: "/adapters/esphome",
            emitted: &["cover@1"],
            accepted: &["cover@1"],
            values: vec![("cover@1", json!({ "position": 0.4, "state": "open" }))],
        },
        DemoDevice {
            path: DRIVEWAY,
            owner: "/adapters/frigate",
            emitted: &["camera.snapshot@1", "motion@1"],
            accepted: &[],
            values: vec![
                (
                    "camera.snapshot@1",
                    json!({ "camera": "driveway", "path": "/api/driveway/latest.jpg", "kind": "jpeg",
                            "requires_auth": true, "detecting": false,
                            "observed_at": "2026-12-01T18:31:00Z" }),
                ),
                ("motion@1", json!({ "detected": false })),
            ],
        },
        DemoDevice {
            path: PRINTER,
            owner: "/adapters/bambu",
            emitted: &["printer3d@1"],
            accepted: &["printer3d@1"],
            values: vec![(
                "printer3d@1",
                json!({ "state": "printing", "progress_percent": 42, "remaining_minutes": 23,
                        "layer": 12, "total_layers": 100, "nozzle_target_celsius": 215,
                        "bed_target_celsius": 60, "speed": "standard" }),
            )],
        },
        DemoDevice {
            path: NOZZLE,
            owner: "/adapters/bambu",
            emitted: &["temperature@1"],
            accepted: &[],
            values: vec![("temperature@1", json!({ "celsius": 210.5, "unit": "C" }))],
        },
        DemoDevice {
            path: BED,
            owner: "/adapters/bambu",
            emitted: &["temperature@1"],
            accepted: &[],
            values: vec![("temperature@1", json!({ "celsius": 60.0, "unit": "C" }))],
        },
        DemoDevice {
            path: GUEST_MODE,
            owner: "/adapters/helpers",
            emitted: &["switch@1"],
            accepted: &["switch@1"],
            values: vec![("switch@1", json!({ "on": false }))],
        },
        DemoDevice {
            path: PORCH_PLUG,
            owner: "/adapters/shelly",
            emitted: &["switch@1"],
            accepted: &["switch@1"],
            values: vec![("switch@1", json!({ "on": true }))],
        },
    ]
}

fn descriptor(name: &str, safety: SafetyClass, json_schema: Value, description: &str) -> SchemaDescriptor {
    SchemaDescriptor {
        name: name.to_owned(),
        retained: true,
        ephemeral: false,
        safety,
        json_schema,
        description: description.to_owned(),
    }
}

/// Adds the demo devices, their schemas and one earlier reading for the offline patio lights.
pub fn extend(bundle: &mut FixtureBundle) {
    let critical = [
        ("security_system@1", "Alarm panel state"),
        ("security_system.request@1", "Arm or disarm an alarm panel"),
        ("alarm.control@1", "Arm, disarm or panic an alarm panel"),
        ("valve@1", "Water valve state and control"),
        ("printer3d@1", "3D printer state and control"),
        ("blind@1", "Window covering position"),
    ];
    for (name, desc) in critical {
        bundle.schemas.insert(
            name.to_owned(),
            descriptor(name, SafetyClass::Critical, json!({ "type": "object" }), desc),
        );
    }
    bundle.schemas.insert(
        "color@1".to_owned(),
        descriptor(
            "color@1",
            SafetyClass::Standard,
            json!({ "type": "object", "properties": {
                "hue": { "type": "number", "minimum": 0.0, "maximum": 360.0 },
                "saturation": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
            } }),
            "Light colour as hue and saturation",
        ),
    );

    let first_id = bundle.things.len() as u32 + 100;
    for (i, device) in devices().into_iter().enumerate() {
        bundle.things.push(ThingRecord {
            thing_id: ThingId {
                id: format!("0196a100-0000-7000-8000-00000001{:04x}", first_id + i as u32),
                generation: 1,
            },
            primary_path: device.path.to_owned(),
            aliases: Vec::new(),
            schemas_emitted: device.emitted.iter().map(|s| (*s).to_owned()).collect(),
            schemas_accepted: device.accepted.iter().map(|s| (*s).to_owned()).collect(),
            owner: Some(device.owner.to_owned()),
            created_at: "2026-12-01T08:00:00Z".to_owned(),
            mount_timestamps: Default::default(),
        });
        for (schema, payload) in device.values {
            bundle
                .values
                .insert((device.path.to_owned(), schema.to_owned()), payload);
        }
    }

    // The patio lights' last reading before they dropped off, so "last seen" has a time.
    let patio = bundle
        .things
        .iter()
        .find(|t| t.primary_path == paths::PATIO_LIGHTS)
        .map(|t| t.thing_id.clone());
    if let Some(thing_id) = patio {
        bundle.events.insert(
            0,
            Event {
                id: "0196a1b0-0001-7000-8000-00000000e001".to_owned(),
                thing_id,
                path: paths::PATIO_LIGHTS.to_owned(),
                schema: "switch@1".to_owned(),
                timestamp: "2026-12-01T16:12:00Z".to_owned(),
                payload: json!({ "on": false }),
                kind: EventKind::Fact,
                causality: Causality {
                    trace_id: "0196a1b0-0000-7000-8000-00000000e000".to_owned(),
                    caused_by: None,
                    hop_count: 16,
                    visited_buses: vec!["wrath-local".to_owned()],
                },
                provenance: Provenance {
                    origin: Origin::Adapter,
                    tainted_by_external: false,
                    llm_derived: false,
                },
                emitter: "/adapters/zigbee".to_owned(),
                idempotency_key: None,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::model::{DeviceKind, Presence};
    use crate::state::State;
    use std::collections::BTreeSet;

    #[test]
    fn the_demo_home_has_one_of_every_device_kind() {
        let s = State::default();
        let kinds: BTreeSet<String> = s
            .things
            .iter()
            .filter(|t| crate::state::is_home_thing(t))
            .map(|t| format!("{:?}", crate::devices::view_for(&s, t).kind))
            .collect();
        for kind in [
            DeviceKind::SecuritySystem,
            DeviceKind::Printer,
            DeviceKind::Vacuum,
            DeviceKind::Valve,
            DeviceKind::Irrigation,
            DeviceKind::MediaPlayer,
            DeviceKind::Camera,
            DeviceKind::Thermostat,
            DeviceKind::Lock,
            DeviceKind::GarageDoor,
            DeviceKind::Cover,
            DeviceKind::Blind,
            DeviceKind::Fan,
            DeviceKind::Light,
            DeviceKind::Outlet,
            DeviceKind::Switch,
            DeviceKind::Sensor,
        ] {
            assert!(kinds.contains(&format!("{kind:?}")), "demo lacks {kind:?}: {kinds:?}");
        }
        let patio = s
            .things
            .iter()
            .find(|t| t.primary_path == paths::PATIO_LIGHTS)
            .unwrap();
        assert_eq!(
            crate::devices::view_for(&s, patio).presence,
            Presence::Unavailable {
                last_seen: Some("4:12 PM".to_owned())
            }
        );
        let dryer = s.things.iter().find(|t| t.primary_path == paths::DRYER).unwrap();
        assert_eq!(crate::devices::view_for(&s, dryer).presence, Presence::NoData);
    }
}
