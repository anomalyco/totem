//! End-to-end integration tests for `totem-adapter-mqtt` using `MockMqttBroker`
//! and a real `totem-core` `EventBus` + `Supervisor`.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use totem_adapter_mqtt::{
    schemas, DiscoveryComponent, MockMqttBroker, MockMqttTransport, MqttAdapter, MqttAdapterConfig,
};
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};

async fn next_event_matching(
    sub: &totem_core::Subscription,
    schema: SchemaName,
    timeout: Duration,
) -> Event {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for event with schema {schema}"
        );
        let delivery = tokio::time::timeout(remaining, sub.recv())
            .await
            .expect("timeout waiting for bus event")
            .expect("subscription closed unexpectedly");
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        if delivery.event.schema == schema {
            return delivery.event;
        }
    }
}

/// Pins one Thing as the hub does when a person confirms a newly found lock or garage door: the
/// observer's `Request` and `Receive`, and the adapter's `Emit` and `Receive` (a Critical
/// trait on a new Thing is never covered by a path grant).
fn pin_for_requests(bus: &EventBus, observer: &PrincipalId, thing: totem_core::ThingId) {
    let adapter = PrincipalId::new("/adapters/mqtt").unwrap();
    for (principal, action) in [
        (observer.clone(), BusAction::Request),
        (observer.clone(), BusAction::Receive),
        (adapter.clone(), BusAction::Emit),
        (adapter, BusAction::Receive),
    ] {
        bus.grants()
            .add_grant(Grant::new(
                principal,
                action,
                GrantTarget::Thing(thing),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
}

fn setup_bus_and_adapter() -> (
    Arc<EventBus>,
    Arc<Supervisor>,
    MockMqttBroker,
    Arc<MockMqttTransport>,
    Arc<MqttAdapter>,
    PrincipalId,
) {
    let bus = EventBus::new("mqtt-test-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let broker = MockMqttBroker::new();
    let transport = broker.connect_client();
    let adapter = Arc::new(MqttAdapter::new(
        MqttAdapterConfig::default(),
        Arc::clone(&transport) as Arc<dyn totem_adapter_mqtt::MqttTransport>,
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Request,
            GrantTarget::PathGlob(all_mqtt),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn totem_core::Adapter>)
        .unwrap();

    (bus, sup, broker, transport, adapter, observer)
}

#[tokio::test]
async fn zigbee2mqtt_light_sensor_availability_and_command_roundtrip() {
    let (bus, sup, broker, _transport, adapter, observer) = setup_bus_and_adapter();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 128 },
    ));

    // Wait briefly for the adapter to finish initial discovery subscriptions.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 1. Zigbee2MQTT publishes a JSON-schema light + nested sensor sharing one device block.
    broker.publish_str(
        "homeassistant/light/0x00158d0001a2b3c4/light/config",
        r#"{
            "unique_id": "0x00158d0001a2b3c4_light_zigbee2mqtt",
            "name": "Living Room Lamp",
            "schema": "json",
            "brightness": true,
            "brightness_scale": 254,
            "state_topic": "zigbee2mqtt/living_room_lamp",
            "command_topic": "zigbee2mqtt/living_room_lamp/set",
            "availability_mode": "all",
            "availability": [
                {"topic": "zigbee2mqtt/bridge/state", "value_template": "{{ value_json.state }}"},
                {"topic": "zigbee2mqtt/living_room_lamp/availability", "value_template": "{{ value_json.state }}"}
            ],
            "device": {
                "identifiers": ["zigbee2mqtt_0x00158d0001a2b3c4"],
                "manufacturer": "Philips",
                "model": "Hue White",
                "name": "Living Room Lamp"
            }
        }"#,
        true,
    );

    let mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(
        mounted.path.as_str(),
        "/adapters/mqtt/zigbee2mqtt_0x00158d0001a2b3c4/light"
    );
    assert_eq!(mounted.payload["component"], json!("light"));
    assert_eq!(mounted.payload["device"]["manufacturer"], json!("Philips"));
    let light_thing_id = mounted.thing_id;
    let light_path = mounted.path.clone();

    // Publish second component under the SAME device (temperature sensor with value_template).
    broker.publish_str(
        "homeassistant/sensor/0x00158d0001a2b3c4/temperature/config",
        r#"{
            "unique_id": "0x00158d0001a2b3c4_temp_zigbee2mqtt",
            "name": "Lamp Temperature",
            "state_topic": "zigbee2mqtt/living_room_lamp",
            "value_template": "{{ value_json.temperature | float | round(1) }}",
            "unit_of_measurement": "C",
            "device_class": "temperature",
            "device": {
                "identifiers": ["zigbee2mqtt_0x00158d0001a2b3c4"],
                "name": "Living Room Lamp"
            }
        }"#,
        true,
    );

    let sensor_mounted =
        next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(
        sensor_mounted.path.as_str(),
        "/adapters/mqtt/zigbee2mqtt_0x00158d0001a2b3c4/temperature"
    );

    // 2. Test availability_mode: "all" (offline until BOTH bridge & device are online).
    broker.publish_str("zigbee2mqtt/bridge/state", r#"{"state":"online"}"#, true);
    let avty1 = next_event_matching(&sub, schemas::availability(), Duration::from_secs(2)).await;
    assert_eq!(avty1.thing_id, light_thing_id);
    assert_eq!(avty1.payload["status"], json!("offline"));

    broker.publish_str(
        "zigbee2mqtt/living_room_lamp/availability",
        r#"{"state":"online"}"#,
        true,
    );
    let avty2 = next_event_matching(&sub, schemas::availability(), Duration::from_secs(2)).await;
    assert_eq!(avty2.thing_id, light_thing_id);
    assert_eq!(avty2.payload["status"], json!("online"));

    // 3. Inbound MQTT state publish produces BOTH light.state@1 and sensor.reading@1!
    broker.publish_str(
        "zigbee2mqtt/living_room_lamp",
        r#"{"state":"ON","brightness":127,"temperature":22.46}"#,
        false,
    );

    let mut got_light = None;
    let mut got_sensor = None;
    for _ in 0..12 {
        let ev = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .unwrap()
            .unwrap()
            .event;
        if ev.schema == schemas::light_state() {
            got_light = Some(ev);
        } else if ev.schema == schemas::sensor_reading() {
            got_sensor = Some(ev);
        }
        if got_light.is_some() && got_sensor.is_some() {
            break;
        }
    }

    let light_ev = got_light.expect("expected light.state@1");
    assert_eq!(light_ev.thing_id, light_thing_id);
    assert_eq!(light_ev.payload["on"], json!(true));
    assert_eq!(light_ev.payload["brightness"], json!(127.0));
    assert_eq!(light_ev.payload["brightness_pct"], json!(50));

    let sensor_ev = got_sensor.expect("expected sensor.reading@1");
    assert_eq!(sensor_ev.payload["value"], json!(22.5));
    assert_eq!(sensor_ev.payload["unit"], json!("C"));
    assert_eq!(sensor_ev.payload["device_class"], json!("temperature"));

    // 4. Outbound Totem Request -> MQTT command publish + correlated Response!
    let req = Event::request(
        light_thing_id,
        light_path.clone(),
        schemas::light_command_request(),
        json!({ "on": true, "brightness_pct": 100 }),
        2_000,
        observer.clone(),
        Origin::Human,
    );
    let resp = bus.request(req).await.unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.schema, schemas::light_command_response());
    assert_eq!(resp.payload["ok"], json!(true));

    let cmd_msgs = broker.published_on("zigbee2mqtt/living_room_lamp/set");
    assert_eq!(cmd_msgs.len(), 1);
    let cmd_json: serde_json::Value = serde_json::from_slice(&cmd_msgs[0].payload).unwrap();
    assert_eq!(cmd_json["state"], json!("ON"));
    assert_eq!(cmd_json["brightness"], json!(254));

    assert_eq!(adapter.mounted_things().len(), 2);
    sup.shutdown_all();
}

#[tokio::test]
async fn covers_all_remaining_components_zwave_tasmota_shelly_esphome_frigate() {
    let (bus, sup, broker, _transport, adapter, observer) = setup_bus_and_adapter();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 256 },
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 1. Tasmota switch (abbreviated keys + `~`)
    broker.publish_str(
        "homeassistant/switch/tasmota_01/relay/config",
        r#"{
            "~": "tasmota/desk",
            "uniq_id": "tasmota_desk_1",
            "stat_t": "~/stat/POWER",
            "cmd_t": "~/cmnd/POWER",
            "pl_on": "ON",
            "pl_off": "OFF"
        }"#,
        true,
    );
    let sw_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 2. Z-Wave JS UI lock
    broker.publish_str(
        "homeassistant/lock/node_4/front_door/config",
        r#"{
            "unique_id": "zwave_node4_lock",
            "state_topic": "zwave/front_door/lock/state",
            "command_topic": "zwave/front_door/lock/set",
            "value_template": "{{ value_json.state }}",
            "payload_lock": "LOCK",
            "payload_unlock": "UNLOCK",
            "state_locked": "LOCKED",
            "state_unlocked": "UNLOCKED"
        }"#,
        true,
    );
    let lock_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 3. Shelly cover
    broker.publish_str(
        "homeassistant/cover/shelly_25/blinds/config",
        r#"{
            "unique_id": "shelly_blinds_1",
            "state_topic": "shellies/blinds/roller/0",
            "command_topic": "shellies/blinds/roller/0/command",
            "position_topic": "shellies/blinds/roller/0/pos",
            "set_position_topic": "shellies/blinds/roller/0/command/pos",
            "payload_open": "open",
            "payload_close": "close",
            "payload_stop": "stop"
        }"#,
        true,
    );
    let cover_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 4. ESPHome-MQTT climate + fan + button
    broker.publish_str(
        "homeassistant/climate/esphome_hvac/thermostat/config",
        r#"{
            "unique_id": "esphome_climate_1",
            "current_temperature_topic": "esphome/hvac/curr_temp",
            "temperature_state_topic": "esphome/hvac/target_temp",
            "temperature_command_topic": "esphome/hvac/target_temp/set",
            "mode_state_topic": "esphome/hvac/mode",
            "mode_command_topic": "esphome/hvac/mode/set"
        }"#,
        true,
    );
    let climate_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    broker.publish_str(
        "homeassistant/fan/esphome_air/purifier/config",
        r#"{
            "unique_id": "esphome_fan_1",
            "state_topic": "esphome/air/state",
            "command_topic": "esphome/air/set",
            "percentage_state_topic": "esphome/air/speed",
            "percentage_command_topic": "esphome/air/speed/set"
        }"#,
        true,
    );
    let fan_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    broker.publish_str(
        "homeassistant/button/esphome_air/reboot/config",
        r#"{
            "unique_id": "esphome_btn_1",
            "state_topic": "esphome/air/reboot/event",
            "command_topic": "esphome/air/reboot/press",
            "payload_press": "REBOOT"
        }"#,
        true,
    );
    let btn_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 5. Frigate binary_sensor (4-segment discovery topic without node_id)
    broker.publish_str(
        "homeassistant/binary_sensor/frigate_front_person/config",
        r#"{
            "unique_id": "frigate_front_person",
            "state_topic": "frigate/front/person/occupancy",
            "device_class": "occupancy",
            "payload_on": "ON",
            "payload_off": "OFF"
        }"#,
        true,
    );
    let bs_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(bs_mounted.payload["component"], json!("binary_sensor"));

    // Test inbound states
    broker.publish_str("tasmota/desk/stat/POWER", "ON", false);
    let sw_ev = next_event_matching(&sub, schemas::switch_state(), Duration::from_secs(2)).await;
    assert_eq!(sw_ev.payload["on"], json!(true));

    broker.publish_str("zwave/front_door/lock/state", r#"{"state":"LOCKED"}"#, false);
    let lock_ev = next_event_matching(&sub, schemas::lock_state(), Duration::from_secs(2)).await;
    assert_eq!(lock_ev.payload["locked"], json!(true));

    broker.publish_str("shellies/blinds/roller/0/pos", "65", false);
    let cover_ev = next_event_matching(&sub, schemas::cover_state(), Duration::from_secs(2)).await;
    assert_eq!(cover_ev.payload["position"], json!(65));

    broker.publish_str("esphome/hvac/curr_temp", "21.5", false);
    let clim_ev = next_event_matching(&sub, schemas::climate_state(), Duration::from_secs(2)).await;
    assert_eq!(clim_ev.payload["current_temperature"], json!(21.5));

    broker.publish_str("esphome/air/speed", "75", false);
    let fan_ev = next_event_matching(&sub, schemas::fan_state(), Duration::from_secs(2)).await;
    assert_eq!(fan_ev.payload["percentage"], json!(75));

    broker.publish_str("esphome/air/reboot/event", "PRESSED", false);
    let btn_ev = next_event_matching(&sub, schemas::button_event(), Duration::from_secs(2)).await;
    assert_eq!(btn_ev.payload["pressed"], json!(true));

    broker.publish_str("frigate/front/person/occupancy", "ON", false);
    let bs_ev = next_event_matching(&sub, schemas::binary_sensor_state(), Duration::from_secs(2)).await;
    assert_eq!(bs_ev.payload["active"], json!(true));

    // Test outbound commands
    let sw_resp = bus
        .request(Event::request(
            sw_mounted.thing_id,
            sw_mounted.path.clone(),
            schemas::switch_command_request(),
            json!({ "on": false }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(sw_resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("tasmota/desk/cmnd/POWER")[0].payload, b"OFF");

    let lock_resp = bus
        .request(Event::request(
            lock_mounted.thing_id,
            lock_mounted.path.clone(),
            schemas::lock_command_request(),
            json!({ "action": "unlock" }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    // A lock and its legacy command schema are Critical: unpinned requests are rejected by the
    // bus before reaching the adapter, and nothing is sent.
    assert!(matches!(lock_resp.kind, EventKind::Rejection { .. }));
    assert!(broker.published_on("zwave/front_door/lock/set").is_empty());

    // Even after pinning, the older MQTT-only lock request is refused by the adapter, while
    // `lock@1` (SafetyClass::Critical) drives it.
    pin_for_requests(&bus, &observer, lock_mounted.thing_id);
    let legacy_lock_resp = bus
        .request(Event::request(
            lock_mounted.thing_id,
            lock_mounted.path.clone(),
            schemas::lock_command_request(),
            json!({ "action": "unlock" }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(legacy_lock_resp.kind, EventKind::Response { .. }));
    assert_eq!(legacy_lock_resp.payload["ok"], json!(false));
    assert!(broker.published_on("zwave/front_door/lock/set").is_empty());

    let lock_resp = bus
        .request(Event::request(
            lock_mounted.thing_id,
            lock_mounted.path.clone(),
            SchemaName::parse("lock@1").unwrap(),
            json!({ "locked": false }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert_eq!(lock_resp.payload["ok"], json!(true));
    assert_eq!(broker.published_on("zwave/front_door/lock/set")[0].payload, b"UNLOCK");

    let cover_resp = bus
        .request(Event::request(
            cover_mounted.thing_id,
            cover_mounted.path.clone(),
            schemas::cover_command_request(),
            json!({ "position": 30 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(cover_resp.kind, EventKind::Rejection { .. }));
    assert!(broker.published_on("shellies/blinds/roller/0/command/pos").is_empty());

    pin_for_requests(&bus, &observer, cover_mounted.thing_id);
    let legacy_cover_resp = bus
        .request(Event::request(
            cover_mounted.thing_id,
            cover_mounted.path.clone(),
            schemas::cover_command_request(),
            json!({ "position": 30 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(legacy_cover_resp.kind, EventKind::Response { .. }));
    assert_eq!(legacy_cover_resp.payload["ok"], json!(false));
    assert!(broker.published_on("shellies/blinds/roller/0/command/pos").is_empty());
    let cover_resp = bus
        .request(Event::request(
            cover_mounted.thing_id,
            cover_mounted.path.clone(),
            SchemaName::parse("cover@1").unwrap(),
            json!({ "position": 0.3 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert_eq!(cover_resp.payload["ok"], json!(true));
    assert_eq!(broker.published_on("shellies/blinds/roller/0/command/pos")[0].payload, b"30");

    let clim_resp = bus
        .request(Event::request(
            climate_mounted.thing_id,
            climate_mounted.path.clone(),
            schemas::climate_command_request(),
            json!({ "mode": "heat", "target_temperature": 23.0 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(clim_resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("esphome/hvac/mode/set")[0].payload, b"heat");
    assert_eq!(broker.published_on("esphome/hvac/target_temp/set")[0].payload, b"23");

    let fan_resp = bus
        .request(Event::request(
            fan_mounted.thing_id,
            fan_mounted.path.clone(),
            schemas::fan_command_request(),
            json!({ "on": true, "percentage": 80 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(fan_resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("esphome/air/set")[0].payload, b"ON");
    assert_eq!(broker.published_on("esphome/air/speed/set")[0].payload, b"80");

    let btn_resp = bus
        .request(Event::request(
            btn_mounted.thing_id,
            btn_mounted.path.clone(),
            schemas::button_command_request(),
            json!({}),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(btn_resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("esphome/air/reboot/press")[0].payload, b"REBOOT");

    assert_eq!(adapter.mounted_things().len(), 7);
    sup.shutdown_all();
}

#[tokio::test]
async fn stable_thing_id_on_update_clean_unmount_and_hardware_replacement() {
    let (bus, sup, broker, _transport, adapter, observer) = setup_bus_and_adapter();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    let disc_topic = "homeassistant/switch/office/plug/config";
    broker.publish_str(
        disc_topic,
        r#"{"unique_id":"uid_plug_a","name":"Office Plug","state_topic":"office/plug/state"}"#,
        true,
    );
    let m1 = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    let first_tid = m1.thing_id;

    // Republishing updated config for the SAME unique_id preserves exact ThingId.
    broker.publish_str(
        disc_topic,
        r#"{"unique_id":"uid_plug_a","name":"Office Plug Renamed","state_topic":"office/plug/state_v2"}"#,
        true,
    );
    let m2 = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(m2.thing_id, first_tid);
    assert_eq!(
        adapter.thing_by_unique_id("uid_plug_a").unwrap().component,
        DiscoveryComponent::Switch
    );

    // Empty payload removes config -> unmounts cleanly & emits offline + unmounted.
    broker.publish_str(disc_topic, "", true);
    let avty_off = next_event_matching(&sub, schemas::availability(), Duration::from_secs(2)).await;
    assert_eq!(avty_off.thing_id, first_tid);
    assert_eq!(avty_off.payload["status"], json!("offline"));

    let unmounted =
        next_event_matching(&sub, schemas::mqtt_thing_unmounted(), Duration::from_secs(2)).await;
    assert_eq!(unmounted.thing_id, first_tid);
    assert!(adapter.thing_by_unique_id("uid_plug_a").is_none());

    // Re-publishing SAME unique_id keeps the stable ThingId.
    broker.publish_str(
        disc_topic,
        r#"{"unique_id":"uid_plug_a","name":"Office Plug Back","state_topic":"office/plug/state"}"#,
        true,
    );
    let m3 = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(m3.thing_id, first_tid);

    // Unmount again, then mount a DIFFERENT unique_id at the same path -> mints NEW ThingId (Invariant 1)!
    broker.publish_str(disc_topic, "", true);
    let _ = next_event_matching(&sub, schemas::mqtt_thing_unmounted(), Duration::from_secs(2)).await;

    broker.publish_str(
        disc_topic,
        r#"{"unique_id":"uid_plug_replacement","name":"New Hardware Plug","state_topic":"office/plug/state"}"#,
        true,
    );
    let m4 = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_ne!(m4.thing_id, first_tid);
    assert_eq!(m4.thing_id.generation, first_tid.generation + 1);

    sup.shutdown_all();
}

#[tokio::test]
async fn reconnect_resubscribes_active_state_and_availability_topics() {
    let (bus, sup, broker, transport, _adapter, observer) = setup_bus_and_adapter();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    broker.publish_str(
        "homeassistant/sensor/garage/temp/config",
        r#"{
            "unique_id": "garage_temp_1",
            "state_topic": "garage/temp/state",
            "availability_topic": "garage/temp/lwt"
        }"#,
        true,
    );
    let _ = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // Simulate a clean-session MQTT broker disconnect + reconnect (drops all server subscriptions).
    broker.simulate_reconnect(transport.client_id());
    tokio::time::sleep(Duration::from_millis(40)).await;

    // State and availability publishes after reconnect MUST still be received!
    broker.publish_str("garage/temp/lwt", "online", false);
    let avty = next_event_matching(&sub, schemas::availability(), Duration::from_secs(2)).await;
    assert_eq!(avty.payload["status"], json!("online"));

    broker.publish_str("garage/temp/state", "19.5", false);
    let reading = next_event_matching(&sub, schemas::sensor_reading(), Duration::from_secs(2)).await;
    assert_eq!(reading.payload["value"], json!(19.5));

    sup.shutdown_all();
}

#[tokio::test]
async fn rejects_unique_id_takeover_wildcard_topics_and_enforces_entity_cap() {
    let bus = EventBus::new("mqtt-sec-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let broker = MockMqttBroker::new();
    let transport = broker.connect_client();
    let cfg = MqttAdapterConfig {
        max_mounted_things: 2,
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn totem_adapter_mqtt::MqttTransport>,
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Request,
            GrantTarget::PathGlob(all_mqtt),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn totem_core::Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 1. Mount legitimate switch with unique_id = "uid_protected".
    broker.publish_str(
        "homeassistant/switch/legit/plug/config",
        r#"{
            "unique_id": "uid_protected",
            "state_topic": "legit/plug/state",
            "command_topic": "legit/plug/set"
        }"#,
        true,
    );
    let legit = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 2. Attacker tries to hijack "uid_protected" from a different discovery topic_key!
    broker.publish_str(
        "homeassistant/switch/attacker/plug/config",
        r#"{
            "unique_id": "uid_protected",
            "state_topic": "attacker/plug/state",
            "command_topic": "attacker/plug/set"
        }"#,
        true,
    );

    // 3. Attacker tries to inject wildcard `#` / `+` state_topic.
    broker.publish_str(
        "homeassistant/sensor/attacker/wildcard/config",
        r##"{
            "unique_id": "uid_wildcard",
            "state_topic": "#"
        }"##,
        true,
    );
    broker.publish_str(
        "homeassistant/sensor/attacker/plus/config",
        r#"{
            "unique_id": "uid_plus",
            "state_topic": "zigbee2mqtt/+/state"
        }"#,
        true,
    );

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(adapter.thing_by_unique_id("uid_wildcard").is_none());
    assert!(adapter.thing_by_unique_id("uid_plus").is_none());
    assert_eq!(adapter.mounted_things().len(), 1);

    // Commands to the legitimate Thing MUST still go to legit/plug/set, never attacker/plug/set.
    let resp = bus
        .request(Event::request(
            legit.thing_id,
            legit.path.clone(),
            schemas::switch_command_request(),
            json!({ "on": true }),
            2_000,
            observer,
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("legit/plug/set").len(), 1);
    assert!(broker.published_on("attacker/plug/set").is_empty());

    // 4. Cap enforcement (max_mounted_things = 2): second mounts, third is rejected.
    broker.publish_str(
        "homeassistant/sensor/room/s2/config",
        r#"{"unique_id":"uid_2","state_topic":"room/s2"}"#,
        true,
    );
    let _ = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    broker.publish_str(
        "homeassistant/sensor/room/s3/config",
        r#"{"unique_id":"uid_3","state_topic":"room/s3"}"#,
        true,
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(adapter.mounted_things().len(), 2);
    assert!(adapter.thing_by_unique_id("uid_3").is_none());

    sup.shutdown_all();
}

/// The task keeps running while the broker is away, so the broker connection is reported as
/// retained `adapter.health@1` on the bridge Thing: once per change.
#[tokio::test]
async fn the_broker_connection_is_reported_as_health() {
    let (bus, sup, broker, transport, _adapter, observer) = setup_bus_and_adapter();
    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Exact(SchemaName::adapter_health()),
        )
        .with_retained(true),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    let up = next_event_matching(&sub, SchemaName::adapter_health(), Duration::from_secs(2)).await;
    assert_eq!(up.payload["status"], json!("running"));
    assert_eq!(up.path.as_str(), "/adapters/mqtt");

    broker.simulate_reconnect(transport.client_id());
    let down = next_event_matching(&sub, SchemaName::adapter_health(), Duration::from_secs(2)).await;
    assert_eq!(down.payload["status"], json!("disconnected"));
    assert_eq!(down.payload["reason"], json!("simulated broker reconnect"));
    let back = next_event_matching(&sub, SchemaName::adapter_health(), Duration::from_secs(2)).await;
    assert_eq!(back.payload["status"], json!("running"));

    sup.shutdown_all();
}
