//! Hub answers in the documented shapes, for the demo home, tests and snapshot scenes.
//!
//! Names are invented and addresses come from the documentation range 192.0.2.0/24.

use serde_json::{Value, json};

use crate::manage::wire::{
    CatalogEntry, FoundItem, HomekitPairing, IntegrationSettings, catalog_from, found_from,
    homekit_from, settings_from,
};

/// `GET /v1/integrations/catalog`.
pub fn catalog_json() -> Value {
    json!({ "integrations": [
        { "id": "hue", "name": "Philips Hue", "category": "lights",
          "summary": "Lights and sensors on a Hue bridge.", "connection": "local",
          "add": "pairing", "state": "not_added", "allowed": true,
          "fields": [{ "key": "host", "label": "Bridge address", "kind": "host", "required": true,
            "help": "Shown in the Hue app under Settings, Bridges.", "default": null }],
          "steps": [{ "id": "press_link_button", "title": "Press the link button",
            "message": "Press the round button on top of the bridge, then select Continue.",
            "physical": true }] },
        { "id": "lutron", "name": "Lutron Caséta", "category": "lights",
          "summary": "Dimmers, switches and shades on a Caséta bridge.", "connection": "local",
          "add": "pairing", "state": "added_in_config_file", "allowed": true,
          "fields": [{ "key": "host", "label": "Bridge address", "kind": "host", "required": true }],
          "steps": [{ "id": "press_pairing_button", "title": "Press the pairing button",
            "message": "Press the small button on the back of the bridge, then select Continue.",
            "physical": true }] },
        { "id": "lifx", "name": "LIFX", "category": "lights",
          "summary": "Wi-Fi bulbs and strips on your network.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true, "fields": [] },
        { "id": "insteon", "name": "Insteon", "category": "lights",
          "summary": "Switches and dimmers through a USB modem.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true,
          "fields": [{ "key": "port", "label": "Modem", "kind": "select", "required": true,
            "options_from": "/v1/integrations/insteon/options/port",
            "help": "The Insteon modem plugged into the hub." }] },
        { "id": "shelly", "name": "Shelly", "category": "lights",
          "summary": "Shelly switches and plugs on your network.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true,
          "fields": [{ "key": "devices", "label": "Devices", "kind": "group", "required": true,
            "min": 1, "max": 16, "add_label": "Add another device", "item_label": "Device",
            "fields": [
              { "key": "host", "label": "Address", "kind": "host", "required": true },
              { "key": "name", "label": "Name", "kind": "text",
                "help": "Shown on Home. Leave it empty to use the device's own name." }
            ] }] },
        { "id": "tuya", "name": "Tuya", "category": "lights",
          "summary": "Tuya plugs, switches and lights on your network.", "connection": "local",
          "add": "config_file", "state": "not_added", "allowed": false,
          "blocked_reason": "This integration is set up in the hub's config file. Its guide shows how." },
        { "id": "nest", "name": "Google Nest", "category": "climate",
          "summary": "Thermostats and cameras in your Google account.", "connection": "cloud",
          "add": "form", "state": "not_added", "allowed": true },
        { "id": "homekit_controller", "name": "HomeKit accessories", "category": "bridges",
          "summary": "Accessories that pair with a setup code.", "connection": "local",
          "add": "pairing", "state": "not_added", "allowed": true,
          "fields": [
            { "key": "host", "label": "Accessory address", "kind": "host", "required": true },
            { "key": "setup_code", "label": "Setup code", "kind": "text", "required": true,
              "help": "The 8 digits on the accessory's label." }
          ],
          "steps": [] },
        { "id": "ha_bridge", "name": "Home Assistant", "category": "bridges",
          "summary": "Bring in the devices of a Home Assistant server.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true,
          "fields": [
            { "key": "host", "label": "Server address", "kind": "host", "required": true },
            { "key": "port", "label": "Port", "kind": "number", "default": 8123 },
            { "key": "token", "label": "Access token", "kind": "secret", "required": true,
              "help": "A long-lived token from your Home Assistant profile page." },
            { "key": "https", "label": "Use HTTPS", "kind": "toggle", "default": false }
          ] },
        { "id": "esphome", "name": "ESPHome", "category": "sensors",
          "summary": "Sensors and switches running ESPHome firmware.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true,
          "fields": [
            { "key": "host", "label": "Device address", "kind": "host", "required": true },
            { "key": "key", "label": "Encryption key", "kind": "secret",
              "help": "Only if the device's configuration sets one." }
          ] },
        { "id": "mqtt", "name": "MQTT", "category": "network",
          "summary": "Devices that talk through an MQTT broker.", "connection": "local",
          "add": "form", "state": "added", "allowed": true,
          "fields": [
            { "key": "host", "label": "Broker address", "kind": "host", "required": true,
              "help": "The computer the broker runs on, like 192.168.1.20." },
            { "key": "port", "label": "Port", "kind": "number", "default": 1883 },
            { "key": "username", "label": "User name", "kind": "text" },
            { "key": "password", "label": "Password", "kind": "secret", "required": true },
            { "key": "tls", "label": "Encrypt the connection", "kind": "toggle", "default": false }
          ] },
        { "id": "zigbee", "name": "Zigbee", "category": "radios",
          "summary": "Zigbee devices through a coordinator on your network.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true,
          "fields": [
            { "key": "host", "label": "Coordinator address", "kind": "host", "required": true },
            { "key": "radio", "label": "Radio type", "kind": "select", "required": true,
              "options": [{ "value": "ezsp", "label": "Silicon Labs" },
                          { "value": "znp", "label": "Texas Instruments" }] }
          ] },
        { "id": "zwave", "name": "Z-Wave", "category": "radios",
          "summary": "Z-Wave devices through a Z-Wave server.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true,
          "fields": [{ "key": "host", "label": "Server address", "kind": "host", "required": true }] },
        { "id": "matter", "name": "Matter", "category": "radios",
          "summary": "Matter devices through a Matter server.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true,
          "fields": [{ "key": "host", "label": "Server address", "kind": "host", "required": true }] },
        { "id": "homekit", "name": "Apple Home", "category": "apple",
          "summary": "Show this hub's devices in the Home app on iPhone, iPad and Mac.",
          "connection": "local", "add": "form", "state": "not_added", "allowed": true,
          "fields": [] },
        { "id": "weather", "name": "Weather", "category": "weather",
          "summary": "Forecast and conditions for your location.", "connection": "local",
          "add": "form", "state": "not_added", "allowed": true,
          "fields": [
            { "key": "latitude", "label": "Latitude", "kind": "number", "required": true },
            { "key": "longitude", "label": "Longitude", "kind": "number", "required": true }
          ] },
        { "id": "sun", "name": "Sun", "category": "weather",
          "summary": "Sunrise and sunset times for routines.", "connection": "local",
          "add": "form", "state": "added", "allowed": true, "fields": [] }
    ]})
}

pub fn catalog() -> Vec<CatalogEntry> {
    catalog_from(&catalog_json())
}

/// `GET /v1/integrations/found`: one bridge to offer, one device that is already added.
pub fn found_json() -> Value {
    json!({ "found": [
        { "found_id": "f-3c1a9e20", "integration": "hue", "name": "Philips Hue Bridge",
          "address": "192.0.2.10", "values": { "host": "192.0.2.10" },
          "already_added": false, "last_seen_ms": 1_796_300_000_000_u64 },
        { "found_id": "f-77d02b41", "integration": "esphome", "name": "Garage Sensor",
          "address": "192.0.2.31", "values": { "host": "192.0.2.31" },
          "already_added": true, "last_seen_ms": 1_796_300_000_000_u64 }
    ]})
}

pub fn found() -> Vec<FoundItem> {
    found_from(&found_json())
}

/// `GET /v1/integrations/{id}/settings` for the sample integrations that are added.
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
        "sun" => Some(json!({ "id": "sun", "source": "app", "enabled": true, "values": {} })),
        _ => None,
    }
}

pub fn settings(id: &str) -> Option<IntegrationSettings> {
    settings_from(&settings_json(id)?)
}

/// `GET /v1/integrations/insteon/options/port`: the serial ports plugged into the hub.
pub fn serial_ports_json() -> Value {
    json!({ "options": [
        { "value": "/dev/ttyUSB0", "label": "USB serial port (ttyUSB0)" },
        { "value": "/dev/ttyACM0", "label": "USB modem (ttyACM0)" }
    ]})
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

/// A poll after the bridge stopped answering.
pub fn pairing_failed() -> Value {
    json!({
        "pairing_id": "p_7Hc2", "integration": "hue", "status": "failed",
        "error": { "code": "bridge_unreachable",
          "message": "The bridge stopped answering. Check that it is plugged in and on the same network, then try again." }
    })
}

/// `integration.status@1` payloads for the sample integrations that are added.
pub fn statuses(now_ms: u64) -> Vec<Value> {
    vec![
        json!({
            "id": "mqtt", "name": "MQTT", "state": "retrying",
            "message": "Could not reach the broker at 192.0.2.20",
            "since_ms": now_ms.saturating_sub(120_000), "retry_at_ms": now_ms + 30_000
        }),
        json!({ "id": "lutron", "name": "Lutron Caséta", "state": "running",
            "since_ms": now_ms.saturating_sub(86_400_000) }),
        json!({ "id": "sun", "name": "Sun", "state": "running",
            "since_ms": now_ms.saturating_sub(86_400_000) }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_sample_reads_back() {
        assert_eq!(catalog().len(), 17);
        assert_eq!(crate::manage::wire::options_from(&serial_ports_json()).len(), 2);
        assert_eq!(found().len(), 2);
        assert!(settings("mqtt").is_some() && settings("lutron").unwrap().read_only());
        assert_eq!(homekit().setup_code, "482-91-375");
        assert!(crate::manage::wire::pairing_from(&pairing_waiting()).is_some());
        assert!(crate::manage::wire::pairing_from(&pairing_failed()).is_some());
    }
}
