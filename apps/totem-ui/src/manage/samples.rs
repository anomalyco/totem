//! Hub answers in the hub's real shapes, for the demo home, tests and snapshot scenes.
//!
//! The catalog is the hub's own `GET /v1/integrations/catalog` answer (`hub_catalog.json`, from
//! a fresh hub that sees no serial ports, written and checked by the hub's `app_catalog_copy`
//! test), with three entries marked as added. Names are
//! invented and addresses come from the documentation range 192.0.2.0/24.

use serde_json::{Value, json};

use crate::manage::wire::{
    CatalogEntry, FoundItem, HomekitPairing, IntegrationSettings, catalog_from, found_from,
    homekit_from, settings_from,
};

/// The hub's catalog as a fresh hub lists it.
const HUB_CATALOG: &str = include_str!("hub_catalog.json");

/// `GET /v1/integrations/catalog`, with MQTT and Sun added from the app and Lutron set in
/// the hub's config file.
pub fn catalog_json() -> Value {
    let mut body: Value = serde_json::from_str(HUB_CATALOG).unwrap_or_else(|_| json!({ "integrations": [] }));
    if let Some(list) = body.get_mut("integrations").and_then(Value::as_array_mut) {
        for entry in list.iter_mut() {
            let state = match entry.get("id").and_then(Value::as_str) {
                Some("mqtt" | "sun") => "added",
                Some("lutron") => "added_in_config_file",
                _ => continue,
            };
            entry["state"] = json!(state);
        }
    }
    body
}

pub fn catalog() -> Vec<CatalogEntry> {
    catalog_from(&catalog_json())
}

/// The catalog once a serial port is plugged into the hub: Insteon's modem select lists it.
pub fn catalog_with_serial_port_json() -> Value {
    let mut body = catalog_json();
    if let Some(list) = body.get_mut("integrations").and_then(Value::as_array_mut) {
        for entry in list.iter_mut().filter(|e| e["id"] == "insteon") {
            entry["fields"][0]["options"] = json!([
                { "value": "/dev/ttyUSB0", "label": "/dev/ttyUSB0" },
                { "value": "/dev/ttyACM0", "label": "/dev/ttyACM0" }
            ]);
            entry["fields"][0]["default"] = json!("/dev/ttyUSB0");
        }
    }
    body
}

/// `GET /v1/integrations/found`: a bridge that announces its own name and model, a plug that
/// announces only what it is, and a sensor that is already added.
pub fn found_json() -> Value {
    json!({ "found": [
        { "found_id": "f-3c1a9e20", "integration": "hue", "name": "Philips Hue Bridge",
          "device_name": "Upstairs bridge", "model": "Hue Bridge v2",
          "address": "192.0.2.10", "values": { "host": "192.0.2.10" },
          "already_added": false, "last_seen_ms": 1_796_300_000_000_u64 },
        { "found_id": "f-5b2e7c11", "integration": "shelly", "name": "Shelly Plus 1PM",
          "address": "192.0.2.21", "values": { "devices": [{ "host": "192.0.2.21" }] },
          "already_added": false, "last_seen_ms": 1_796_300_000_000_u64 },
        { "found_id": "f-77d02b41", "integration": "esphome", "name": "Garage Sensor",
          "address": "192.0.2.31", "values": { "host": "192.0.2.31" },
          "already_added": true, "last_seen_ms": 1_796_300_000_000_u64 }
    ]})
}

pub fn found() -> Vec<FoundItem> {
    found_from(&found_json())
}

/// `GET /v1/integrations/{id}/settings` for the sample integrations that are added, and for
/// Shelly with two devices, one with a saved password.
pub fn settings_json(id: &str) -> Option<Value> {
    match id {
        "mqtt" => Some(json!({
            "id": "mqtt", "source": "app", "enabled": true,
            "values": { "host": "192.0.2.20", "port": 1883, "username": "totem" },
            "secrets": { "password": { "saved": true } }
        })),
        "lutron" => Some(json!({
            "id": "lutron", "source": "config_file", "enabled": true,
            "values": { "host": "192.0.2.12" }, "secrets": {}
        })),
        "sun" => Some(json!({
            "id": "sun", "source": "app", "enabled": true,
            "values": { "latitude": 52.37, "longitude": 4.9 }, "secrets": {}
        })),
        "shelly" => Some(json!({
            "id": "shelly", "source": "app", "enabled": true,
            "values": { "devices": [
                { "family": "switch", "host": "192.0.2.40", "name": "kitchen" },
                { "family": "light", "host": "192.0.2.41", "name": "porch-light" } ] },
            "secrets": { "devices.kitchen.password": { "saved": false },
                         "devices.porch-light.password": { "saved": true } }
        })),
        _ => None,
    }
}

pub fn settings(id: &str) -> Option<IntegrationSettings> {
    settings_from(&settings_json(id)?)
}

/// `GET /v1/integrations/homekit/pairing`.
pub fn homekit_json() -> Value {
    json!({ "setup_code": "482-91-375", "setup_uri": "X-HM://0023ISYWYTOTM", "paired": false })
}

pub fn homekit() -> HomekitPairing {
    homekit_from(&homekit_json()).unwrap_or(HomekitPairing {
        setup_code: String::new(),
        setup_uri: String::new(),
        paired: false,
    })
}

/// The answer to starting the Hue pairing: waiting for the link button.
pub fn pairing_waiting() -> Value {
    json!({
        "pairing_id": "p_7Hc2", "integration": "hue", "status": "waiting",
        "expires_ms": 1_796_300_900_000_u64,
        "step": { "id": "press_link_button", "title": "Press the link button",
          "message": "Press the round button on top of the bridge, then select Continue.",
          "physical": true, "fields": [] },
        "error": null
    })
}

/// The answer to starting the Lutron pairing: waiting for the pairing button.
pub fn lutron_waiting() -> Value {
    json!({
        "pairing_id": "p_Lu7e", "integration": "lutron", "status": "waiting",
        "expires_ms": 1_796_300_900_000_u64,
        "step": { "id": "press_pairing_button", "title": "Press the pairing button",
          "message": "Press and release the small button on the back of the Smart Bridge, then select Continue within a minute.",
          "physical": true, "fields": [] },
        "error": null
    })
}

/// A poll after the bridge stopped answering.
pub fn pairing_failed() -> Value {
    json!({
        "pairing_id": "p_7Hc2", "integration": "hue", "status": "failed",
        "error": { "code": "bridge_unreachable",
          "message": "The bridge stopped answering. Check that it is plugged in and on the same network, then try again." }
    })
}

/// `integration.status@1` payloads for the sample integrations that are added, as the hub
/// reports them: MQTT's broker does not answer, so it retries with the reason.
pub fn statuses(now_ms: u64) -> Vec<Value> {
    vec![
        json!({
            "id": "mqtt", "name": "MQTT", "state": "retrying",
            "message": "Could not connect: nothing is answering at that address",
            "since_ms": now_ms.saturating_sub(120_000), "retry_at_ms": now_ms + 30_000
        }),
        json!({ "id": "lutron", "name": "Lutron Caseta", "state": "running",
            "since_ms": now_ms.saturating_sub(86_400_000) }),
        json!({ "id": "sun", "name": "Sunrise and sunset", "state": "running",
            "since_ms": now_ms.saturating_sub(86_400_000) }),
    ]
}

/// Shelly with one of its two devices not answering: running, with the hub's message.
pub fn shelly_partly(now_ms: u64) -> Value {
    json!({ "id": "shelly", "name": "Shelly", "state": "running",
        "message": "1 of 2 devices is not answering: Could not connect: the device did not answer in time",
        "since_ms": now_ms.saturating_sub(60_000) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_sample_reads_back() {
        let catalog = catalog();
        // Every entry the hub lists reads; the hub's own test keeps the copy equal to it.
        let listed = catalog_json()["integrations"].as_array().map_or(0, Vec::len);
        assert!(listed > 50);
        assert_eq!(catalog.len(), listed, "the hub's whole catalog");
        assert!(catalog.iter().find(|e| e.id == "mqtt").unwrap().is_added());
        let insteon = |body: Value| {
            catalog_from(&body).into_iter().find(|e| e.id == "insteon").unwrap().fields[0].options.len()
        };
        assert_eq!(insteon(catalog_json()), 0, "a fresh hub sees no serial port");
        assert_eq!(insteon(catalog_with_serial_port_json()), 2);
        assert_eq!(found().len(), 3);
        assert!(settings("mqtt").is_some() && settings("lutron").unwrap().read_only());
        assert!(settings("shelly").unwrap().secrets["devices.porch-light.password"].saved);
        assert_eq!(homekit().setup_code, "482-91-375");
        assert!(crate::manage::wire::pairing_from(&pairing_waiting()).is_some());
        assert!(crate::manage::wire::pairing_from(&lutron_waiting()).is_some());
        assert!(crate::manage::wire::pairing_from(&pairing_failed()).is_some());
    }
}
