//! End-to-end tests for the standard Wrath traits, Critical gating, device-based discovery and
//! Tasmota's own discovery, over `MockMqttBroker` and a real `wrath-core` `EventBus`.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use wrath_adapter_mqtt::{MockMqttBroker, MockMqttTransport, MqttAdapter, MqttAdapterConfig};
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, SafetyClass, SchemaName,
    SchemaPattern, SubscriberClass, Supervisor, ThingId,
};

fn schema(name: &str) -> SchemaName {
    SchemaName::parse(name).unwrap()
}

struct Rig {
    bus: Arc<EventBus>,
    sup: Arc<Supervisor>,
    broker: MockMqttBroker,
    adapter: Arc<MqttAdapter>,
    observer: PrincipalId,
    sub: wrath_core::Subscription,
}

impl Rig {
    async fn start(config: MqttAdapterConfig) -> Self {
        let bus = EventBus::new("mqtt-traits-bus");
        let sup = Supervisor::new(Arc::clone(&bus));
        let broker = MockMqttBroker::new();
        let transport: Arc<MockMqttTransport> = broker.connect_client();
        let adapter = Arc::new(MqttAdapter::new(
            config,
            transport as Arc<dyn wrath_adapter_mqtt::MqttTransport>,
        ));
        let observer = PrincipalId::new("/principals/observer").unwrap();
        bus.grants().register_principal(
            observer.clone(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        );
        let all = PathGlob::new("/adapters/mqtt/**").unwrap();
        for action in [BusAction::Receive, BusAction::Request] {
            bus.grants()
                .add_grant(Grant::new(
                    observer.clone(),
                    action,
                    GrantTarget::PathGlob(all.clone()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ))
                .unwrap();
        }
        let sub = bus.subscribe(Route::observer(
            observer.clone(),
            SubscriberClass::Standard,
            RouteFilter::new(GrantTarget::PathGlob(all), SchemaPattern::Any),
            DeliveryClass::Reliable { capacity: 512 },
        ));
        sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        Self {
            bus,
            sup,
            broker,
            adapter,
            observer,
            sub,
        }
    }

    /// The next event on `thing` (any Thing when `None`) with `schema`.
    async fn next(&self, thing: Option<ThingId>, schema_name: &str) -> Event {
        let wanted = schema(schema_name);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!remaining.is_zero(), "timed out waiting for {schema_name}");
            let delivery = tokio::time::timeout(remaining, self.sub.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for {schema_name}"))
                .expect("subscription open");
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            let ev = delivery.event;
            let is_fact = matches!(ev.kind, EventKind::Fact);
            if is_fact && ev.schema == wanted && thing.is_none_or(|t| t == ev.thing_id) {
                return ev;
            }
        }
    }

    /// Every fact seen within a short window.
    async fn drain(&self) -> Vec<Event> {
        let mut out = Vec::new();
        while let Ok(Some(delivery)) =
            tokio::time::timeout(Duration::from_millis(120), self.sub.recv()).await
        {
            if let Some(ack) = delivery.ack {
                ack.ack();
            }
            if matches!(delivery.event.kind, EventKind::Fact) {
                out.push(delivery.event);
            }
        }
        out
    }

    async fn mount(&self, topic: &str, config: &str) -> Event {
        self.broker.publish_str(topic, config, true);
        self.next(None, "mqtt.thing.mounted@1").await
    }

    async fn request(&self, mounted: &Event, schema_name: &str, payload: Value) -> Event {
        self.bus
            .request(Event::request(
                mounted.thing_id,
                mounted.path.clone(),
                schema(schema_name),
                payload,
                2_000,
                self.observer.clone(),
                Origin::Human,
            ))
            .await
            .unwrap()
    }

    /// Pins the observer's `Request` and `Receive` and the adapter's `Emit` to one Thing, as a
    /// person does when they confirm a newly found lock or garage door.
    fn pin(&self, thing: ThingId) {
        let adapter = PrincipalId::new("/adapters/mqtt").unwrap();
        for (principal, action) in [
            (self.observer.clone(), BusAction::Request),
            (self.observer.clone(), BusAction::Receive),
            (adapter, BusAction::Emit),
        ] {
            self.bus
                .grants()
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

    fn published(&self, topic: &str) -> Vec<String> {
        self.broker
            .published_on(topic)
            .into_iter()
            .map(|m| String::from_utf8(m.payload).unwrap())
            .collect()
    }
}

fn approx(value: &Value, expected: f64) {
    let got = value
        .as_f64()
        .unwrap_or_else(|| panic!("{value} is not a number"));
    assert!(
        (got - expected).abs() < 0.01,
        "expected {expected}, got {got}"
    );
}

#[tokio::test]
async fn rediscovery_refreshes_light_schemas_under_the_same_identity() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    let topic = "homeassistant/light/lamp/config";
    let mut config = json!({
        "unique_id": "lamp", "schema": "json", "state_topic": "lamp",
        "command_topic": "lamp/set", "brightness": false
    });
    let first = rig.mount(topic, &config.to_string()).await;
    let brightness = || {
        rig.bus
            .paths()
            .get(first.thing_id)
            .unwrap()
            .schemas_accepted
            .contains(&schema("brightness@1"))
    };
    assert!(!brightness());
    config["brightness"] = json!(true);
    let upgraded = rig.mount(topic, &config.to_string()).await;
    assert_eq!(upgraded.thing_id, first.thing_id);
    assert!(brightness());
}

#[tokio::test]
async fn a_json_light_reports_and_takes_the_standard_light_traits() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    let light = rig
        .mount(
            "homeassistant/light/0xbulb/light/config",
            r#"{
                "unique_id": "0xbulb_light",
                "schema": "json",
                "brightness": true,
                "brightness_scale": 254,
                "supported_color_modes": ["color_temp", "hs"],
                "state_topic": "z2m/bulb",
                "command_topic": "z2m/bulb/set"
            }"#,
        )
        .await;

    rig.broker.publish_str(
        "z2m/bulb",
        r#"{"state":"ON","brightness":127,"color_mode":"hs","color":{"h":120,"s":50},"color_temp":250}"#,
        false,
    );
    let on = rig.next(Some(light.thing_id), "switch@1").await;
    assert_eq!(on.payload["on"], json!(true));
    let level = rig.next(Some(light.thing_id), "brightness@1").await;
    approx(&level.payload["level"], 0.5);
    let ct = rig.next(Some(light.thing_id), "color_temp@1").await;
    assert_eq!(ct.payload["kelvin"], json!(4000));
    assert_eq!(ct.payload["mireds"], json!(250));
    let color = rig.next(Some(light.thing_id), "color@1").await;
    approx(&color.payload["hue"], 120.0);
    approx(&color.payload["saturation"], 0.5);

    let resp = rig
        .request(&light, "brightness@1", json!({"level": 1.0}))
        .await;
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.payload["ok"], json!(true));
    let resp = rig
        .request(&light, "color@1", json!({"hue": 240.0, "saturation": 1.0}))
        .await;
    assert_eq!(resp.payload["ok"], json!(true));
    let resp = rig
        .request(&light, "color_temp@1", json!({"kelvin": 2500}))
        .await;
    assert_eq!(resp.payload["ok"], json!(true));
    let resp = rig.request(&light, "switch@1", json!({"on": false})).await;
    assert_eq!(resp.payload["ok"], json!(true));

    let sent: Vec<Value> = rig
        .published("z2m/bulb/set")
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[0], json!({"state": "ON", "brightness": 254}));
    assert_eq!(
        sent[1],
        json!({"state": "ON", "color": {"h": 240.0, "s": 100.0}})
    );
    assert_eq!(sent[2], json!({"state": "ON", "color_temp": 400}));
    assert_eq!(sent[3], json!({"state": "OFF"}));

    // A request on a trait the light does not have is refused, and nothing is sent.
    let resp = rig.request(&light, "fan@1", json!({"on": true})).await;
    assert_eq!(resp.payload["ok"], json!(false));
    assert_eq!(rig.published("z2m/bulb/set").len(), 4);
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn a_basic_light_with_separate_topics_converts_each_trait() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    let light = rig
        .mount(
            "homeassistant/light/strip/config",
            r#"{
                "unique_id": "strip",
                "command_topic": "strip/set",
                "state_topic": "strip/state",
                "brightness_command_topic": "strip/bri/set",
                "brightness_state_topic": "strip/bri",
                "brightness_scale": 100,
                "rgb_command_topic": "strip/rgb/set",
                "rgb_state_topic": "strip/rgb",
                "color_temp_command_topic": "strip/ct/set",
                "color_temp_state_topic": "strip/ct"
            }"#,
        )
        .await;
    rig.broker.publish_str("strip/rgb", "255,0,0", false);
    let color = rig.next(Some(light.thing_id), "color@1").await;
    approx(&color.payload["hue"], 0.0);
    approx(&color.payload["saturation"], 1.0);
    assert_eq!(color.payload["r"], json!(255));
    rig.broker.publish_str("strip/bri", "25", false);
    let level = rig.next(Some(light.thing_id), "brightness@1").await;
    approx(&level.payload["level"], 0.25);

    rig.request(&light, "color@1", json!({"hue": 120.0, "saturation": 1.0}))
        .await;
    rig.request(&light, "brightness@1", json!({"level": 0.5}))
        .await;
    rig.request(&light, "color_temp@1", json!({"mireds": 300}))
        .await;
    assert_eq!(rig.published("strip/rgb/set"), vec!["0,255,0"]);
    assert_eq!(rig.published("strip/bri/set"), vec!["50"]);
    assert_eq!(rig.published("strip/ct/set"), vec!["300"]);
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn sensors_and_binary_sensors_report_standard_readings_by_device_class() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    let cases: [(&str, &str, &str); 9] = [
        (
            "temp",
            r#""device_class":"temperature","unit_of_measurement":"°F""#,
            "68",
        ),
        (
            "hum",
            r#""device_class":"humidity","unit_of_measurement":"%""#,
            "41.5",
        ),
        (
            "pwr",
            r#""device_class":"power","unit_of_measurement":"kW""#,
            "1.5",
        ),
        (
            "nrg",
            r#""device_class":"energy","unit_of_measurement":"Wh""#,
            "2500",
        ),
        (
            "bat",
            r#""device_class":"battery","unit_of_measurement":"%""#,
            "87",
        ),
        ("pir", r#""device_class":"motion""#, "ON"),
        ("door", r#""device_class":"door""#, "ON"),
        ("room", r#""device_class":"occupancy""#, "OFF"),
        ("batlow", r#""device_class":"battery""#, "ON"),
    ];
    let mut mounted = Vec::new();
    for (id, class, _) in cases {
        let component = if matches!(id, "pir" | "door" | "room" | "batlow") {
            "binary_sensor"
        } else {
            "sensor"
        };
        let config = format!(r#"{{"unique_id":"{id}","state_topic":"s/{id}",{class}}}"#);
        mounted.push(
            rig.mount(&format!("homeassistant/{component}/{id}/config"), &config)
                .await,
        );
    }
    for (i, (id, _, value)) in cases.iter().enumerate() {
        rig.broker.publish_str(format!("s/{id}"), value, false);
        let thing = Some(mounted[i].thing_id);
        match *id {
            "temp" => {
                let ev = rig.next(thing, "temperature@1").await;
                approx(&ev.payload["celsius"], 20.0);
            }
            "hum" => approx(
                &rig.next(thing, "humidity@1").await.payload["percent"],
                41.5,
            ),
            "pwr" => approx(&rig.next(thing, "power@1").await.payload["watts"], 1500.0),
            "nrg" => approx(&rig.next(thing, "energy@1").await.payload["kwh"], 2.5),
            "bat" => approx(&rig.next(thing, "battery@1").await.payload["level"], 87.0),
            "pir" => assert_eq!(
                rig.next(thing, "motion@1").await.payload["detected"],
                json!(true)
            ),
            "door" => assert_eq!(
                rig.next(thing, "contact@1").await.payload["open"],
                json!(true)
            ),
            "room" => assert_eq!(
                rig.next(thing, "occupancy@1").await.payload["occupied"],
                json!(false)
            ),
            "batlow" => assert_eq!(
                rig.next(thing, "battery@1").await.payload["low"],
                json!(true)
            ),
            _ => unreachable!(),
        }
    }
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn critical_things_take_only_their_critical_trait_and_never_report_optimistically() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;

    // The schemas a lock, cover, valve and alarm use are Critical on the hub.
    for name in ["lock@1", "cover@1", "valve@1", "security_system@1"] {
        let desc = rig.bus.schemas().get(&schema(name)).expect(name);
        assert_eq!(desc.safety, SafetyClass::Critical, "{name}");
    }

    // An optimistic lock (no state topic) still never reports a state it was only asked for.
    let lock = rig
        .mount(
            "homeassistant/lock/door/config",
            r#"{"unique_id":"door","command_topic":"door/set","optimistic":true}"#,
        )
        .await;
    rig.pin(lock.thing_id);
    let resp = rig.request(&lock, "lock@1", json!({"locked": false})).await;
    assert_eq!(resp.payload["ok"], json!(true), "{}", resp.payload);
    assert_eq!(rig.published("door/set"), vec!["UNLOCK"]);
    let after = rig.drain().await;
    assert!(
        !after
            .iter()
            .any(|e| e.schema == schema("lock@1") && e.thing_id == lock.thing_id),
        "a Critical write must not report the state it asked for"
    );

    // The old MQTT-only lock request is refused on a Critical Thing.
    let resp = rig
        .request(&lock, "lock.command.request@1", json!({"action": "lock"}))
        .await;
    assert_eq!(resp.payload["ok"], json!(false));
    assert_eq!(rig.published("door/set"), vec!["UNLOCK"]);

    // A lock with a state topic reports `lock@1` from the device's own word.
    let lock2 = rig
        .mount(
            "homeassistant/lock/gate/config",
            r#"{"unique_id":"gate","command_topic":"gate/set","state_topic":"gate/state"}"#,
        )
        .await;
    rig.pin(lock2.thing_id);
    rig.broker.publish_str("gate/state", "LOCKED", false);
    let ev = rig.next(Some(lock2.thing_id), "lock@1").await;
    assert_eq!(ev.payload["locked"], json!(true));
    assert_eq!(ev.payload["state"], json!("locked"));
    // A word the lock never declared is not read as unlocked.
    rig.broker.publish_str("gate/state", "BANANA", false);
    let after = rig.drain().await;
    assert!(!after.iter().any(|e| e.schema == schema("lock@1")));

    let cover = rig
        .mount(
            "homeassistant/cover/garage/config",
            r#"{"unique_id":"garage","command_topic":"garage/set","position_topic":"garage/pos","set_position_topic":"garage/pos/set"}"#,
        )
        .await;
    rig.pin(cover.thing_id);
    rig.request(&cover, "cover@1", json!({"position": 0.3}))
        .await;
    rig.request(&cover, "cover@1", json!({"action": "open"}))
        .await;
    assert_eq!(rig.published("garage/pos/set"), vec!["30"]);
    assert_eq!(rig.published("garage/set"), vec!["OPEN"]);
    rig.broker.publish_str("garage/pos", "100", false);
    let ev = rig.next(Some(cover.thing_id), "cover@1").await;
    approx(&ev.payload["position"], 1.0);
    let resp = rig
        .request(
            &cover,
            "cover.command.request@1",
            json!({"action": "close"}),
        )
        .await;
    assert_eq!(resp.payload["ok"], json!(false));
    assert_eq!(rig.published("garage/set"), vec!["OPEN"]);

    let valve = rig
        .mount(
            "homeassistant/valve/main/config",
            r#"{"unique_id":"main_valve","command_topic":"valve/set","state_topic":"valve/state"}"#,
        )
        .await;
    rig.pin(valve.thing_id);
    rig.request(&valve, "valve@1", json!({"on": true})).await;
    assert_eq!(rig.published("valve/set"), vec!["OPEN"]);
    rig.broker.publish_str("valve/state", "closed", false);
    let ev = rig.next(Some(valve.thing_id), "valve@1").await;
    assert_eq!(ev.payload["on"], json!(false));

    let alarm = rig
        .mount(
            "homeassistant/alarm_control_panel/house/config",
            r#"{"unique_id":"house","command_topic":"alarm/set","state_topic":"alarm/state"}"#,
        )
        .await;
    rig.pin(alarm.thing_id);
    rig.request(
        &alarm,
        "security_system@1",
        json!({"target_state": "armed_away"}),
    )
    .await;
    rig.request(
        &alarm,
        "security_system@1",
        json!({"target_state": "disarmed"}),
    )
    .await;
    assert_eq!(rig.published("alarm/set"), vec!["ARM_AWAY", "DISARM"]);
    rig.broker.publish_str("alarm/state", "armed_night", false);
    let ev = rig.next(Some(alarm.thing_id), "security_system@1").await;
    assert_eq!(ev.payload["state"], json!("armed_night"));
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn new_components_fan_number_select_scene_humidifier_and_climate() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    let fan = rig
        .mount(
            "homeassistant/fan/attic/config",
            r#"{"unique_id":"attic_fan","command_topic":"fan/set","state_topic":"fan/state",
                "percentage_command_topic":"fan/pct/set","percentage_state_topic":"fan/pct",
                "speed_range_min":1,"speed_range_max":4}"#,
        )
        .await;
    rig.broker.publish_str("fan/pct", "2", false);
    let ev = rig.next(Some(fan.thing_id), "fan@1").await;
    approx(&ev.payload["speed"], 50.0);
    rig.request(&fan, "fan@1", json!({"on": true, "speed": 100}))
        .await;
    assert_eq!(rig.published("fan/set"), vec!["ON"]);
    assert_eq!(rig.published("fan/pct/set"), vec!["4"]);

    let number = rig
        .mount(
            "homeassistant/number/volume/config",
            r#"{"unique_id":"volume","command_topic":"vol/set","state_topic":"vol","min":0,"max":10,"step":1}"#,
        )
        .await;
    rig.broker.publish_str("vol", "7", false);
    let ev = rig.next(Some(number.thing_id), "mqtt.number@1").await;
    assert_eq!(ev.payload["value"], json!(7));
    rig.request(&number, "mqtt.number@1", json!({"value": 3}))
        .await;
    let resp = rig
        .request(&number, "mqtt.number@1", json!({"value": 11}))
        .await;
    assert_eq!(resp.payload["ok"], json!(false));
    assert_eq!(rig.published("vol/set"), vec!["3"]);

    let select = rig
        .mount(
            "homeassistant/select/mode/config",
            r#"{"unique_id":"mode","command_topic":"mode/set","state_topic":"mode","options":["eco","boost"]}"#,
        )
        .await;
    rig.broker.publish_str("mode", "eco", false);
    let ev = rig.next(Some(select.thing_id), "mqtt.select@1").await;
    assert_eq!(ev.payload["option"], json!("eco"));
    rig.request(&select, "mqtt.select@1", json!({"option": "boost"}))
        .await;
    let resp = rig
        .request(&select, "mqtt.select@1", json!({"option": "turbo"}))
        .await;
    assert_eq!(resp.payload["ok"], json!(false));
    assert_eq!(rig.published("mode/set"), vec!["boost"]);

    let scene = rig
        .mount(
            "homeassistant/scene/movie/config",
            r#"{"unique_id":"movie","command_topic":"scene/movie/set","payload_on":"GO"}"#,
        )
        .await;
    rig.request(&scene, "mqtt.scene@1", json!({})).await;
    assert_eq!(rig.published("scene/movie/set"), vec!["GO"]);

    let hum = rig
        .mount(
            "homeassistant/humidifier/bedroom/config",
            r#"{"unique_id":"bed_hum","command_topic":"hum/set","state_topic":"hum/state",
                "target_humidity_command_topic":"hum/target/set","target_humidity_state_topic":"hum/target",
                "current_humidity_topic":"hum/current"}"#,
        )
        .await;
    rig.broker.publish_str("hum/current", "38", false);
    approx(
        &rig.next(Some(hum.thing_id), "humidity@1").await.payload["percent"],
        38.0,
    );
    rig.request(&hum, "mqtt.humidifier@1", json!({"target_humidity": 45}))
        .await;
    rig.request(&hum, "switch@1", json!({"on": true})).await;
    assert_eq!(rig.published("hum/target/set"), vec!["45"]);
    assert_eq!(rig.published("hum/set"), vec!["ON"]);

    let clim = rig
        .mount(
            "homeassistant/climate/hall/config",
            r#"{"unique_id":"hall","temperature_unit":"F","current_temperature_topic":"hall/cur",
                "temperature_command_topic":"hall/target/set","mode_command_topic":"hall/mode/set",
                "mode_state_topic":"hall/mode","action_topic":"hall/action"}"#,
        )
        .await;
    rig.broker.publish_str("hall/cur", "50", false);
    approx(
        &rig.next(Some(clim.thing_id), "thermostat@1").await.payload["current_celsius"],
        10.0,
    );
    rig.request(
        &clim,
        "thermostat@1",
        json!({"mode": "heat", "target_celsius": 20.0}),
    )
    .await;
    assert_eq!(rig.published("hall/mode/set"), vec!["heat"]);
    assert_eq!(rig.published("hall/target/set"), vec!["68"]);
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn an_optimistic_switch_reports_the_state_it_was_asked_for() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    let sw = rig
        .mount(
            "homeassistant/switch/plain/config",
            r#"{"unique_id":"plain","command_topic":"plain/set"}"#,
        )
        .await;
    rig.request(&sw, "switch@1", json!({"on": true})).await;
    let ev = rig.next(Some(sw.thing_id), "switch@1").await;
    assert!(matches!(ev.kind, EventKind::Fact));
    assert_eq!(ev.payload["on"], json!(true));
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn device_based_discovery_mounts_each_component_and_removes_them() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    rig.broker.publish_str(
        "homeassistant/device/plug42/config",
        r#"{
            "dev": {"ids": "plug42", "name": "Plug 42", "mf": "Acme"},
            "o": {"name": "acme-fw", "sw": "1.0"},
            "~": "acme/plug42",
            "state_topic": "~/state",
            "avty_t": "~/status",
            "cmps": {
                "relay": {"p": "switch", "unique_id": "plug42_relay", "command_topic": "~/relay/set",
                          "value_template": "{{ value_json.relay }}"},
                "power": {"p": "sensor", "unique_id": "plug42_power", "device_class": "power",
                          "unit_of_measurement": "W", "value_template": "{{ value_json.power }}"}
            }
        }"#,
        true,
    );
    let first = rig.next(None, "mqtt.thing.mounted@1").await;
    let second = rig.next(None, "mqtt.thing.mounted@1").await;
    let mut ids = vec![
        first.payload["unique_id"].as_str().unwrap().to_string(),
        second.payload["unique_id"].as_str().unwrap().to_string(),
    ];
    ids.sort();
    assert_eq!(ids, vec!["plug42_power", "plug42_relay"]);
    let relay = if first.payload["unique_id"] == json!("plug42_relay") {
        first
    } else {
        second
    };
    assert_eq!(relay.path.as_str(), "/adapters/mqtt/plug42/relay");

    rig.broker
        .publish_str("acme/plug42/status", "online", false);
    let avty = rig.next(Some(relay.thing_id), "availability@1").await;
    assert_eq!(avty.payload["status"], json!("up"));
    rig.broker
        .publish_str("acme/plug42/state", r#"{"relay":"ON","power":12.5}"#, false);
    let facts = rig.drain().await;
    let fact = |name: &str| {
        facts
            .iter()
            .find(|e| e.schema == schema(name))
            .unwrap_or_else(|| panic!("no {name}"))
            .clone()
    };
    let on = fact("switch@1");
    assert_eq!(on.thing_id, relay.thing_id);
    assert_eq!(on.payload["on"], json!(true));
    approx(&fact("power@1").payload["watts"], 12.5);
    rig.request(&relay, "switch@1", json!({"on": false})).await;
    assert_eq!(rig.published("acme/plug42/relay/set"), vec!["OFF"]);

    // A component sent with only its platform is removed; the rest stays.
    rig.broker.publish_str(
        "homeassistant/device/plug42/config",
        r#"{
            "dev": {"ids": "plug42"}, "o": {"name": "acme-fw"}, "~": "acme/plug42",
            "state_topic": "~/state",
            "cmps": {
                "relay": {"p": "switch", "unique_id": "plug42_relay", "command_topic": "~/relay/set"},
                "power": {"p": "sensor"}
            }
        }"#,
        true,
    );
    let gone = rig.next(None, "mqtt.thing.unmounted@1").await;
    assert_eq!(gone.payload["unique_id"], json!("plug42_power"));
    assert!(rig.adapter.thing_by_unique_id("plug42_relay").is_some());
    assert!(rig.adapter.thing_by_unique_id("plug42_power").is_none());

    // An empty payload removes the whole device.
    rig.broker
        .publish_str("homeassistant/device/plug42/config", "", true);
    let gone = rig.next(None, "mqtt.thing.unmounted@1").await;
    assert_eq!(gone.payload["unique_id"], json!("plug42_relay"));
    assert!(rig.adapter.mounted_things().is_empty());
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn tasmota_native_discovery_mounts_relays_and_sensors() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    rig.broker.publish_str(
        "tasmota/discovery/A1B2C3D4E5F6/config",
        r#"{"ip":"192.168.1.50","dn":"Desk","fn":["Desk Lamp","Desk Fan",null,null,null,null,null,null],
            "hn":"tasmota-D4E5F6","mac":"A1B2C3D4E5F6","md":"Sonoff Dual","ofln":"Offline","onln":"Online",
            "state":["OFF","ON","TOGGLE","HOLD"],"sw":"13.1.0","t":"tasmota_D4E5F6","ft":"%prefix%/%topic%/",
            "tp":["cmnd","stat","tele"],"rl":[1,1,0,0,0,0,0,0],"swc":[-1,-1,-1,-1,-1,-1,-1,-1],
            "btn":[0,0,0,0,0,0,0,0],"so":{"4":0,"11":0,"13":0,"17":0,"20":0,"30":0,"68":0,"73":0,"82":0,"114":0,"117":0},
            "lk":0,"lt_st":0,"ver":1}"#,
        true,
    );
    let a = rig.next(None, "mqtt.thing.mounted@1").await;
    let b = rig.next(None, "mqtt.thing.mounted@1").await;
    let (relay1, relay2) = if a.payload["name"] == json!("Desk Lamp") {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(relay1.payload["name"], json!("Desk Lamp"));
    assert_eq!(relay2.payload["component"], json!("switch"));

    rig.broker
        .publish_str("tele/tasmota_D4E5F6/LWT", "Online", true);
    assert_eq!(
        rig.next(Some(relay1.thing_id), "availability@1")
            .await
            .payload["status"],
        json!("up")
    );
    rig.broker
        .publish_str("stat/tasmota_D4E5F6/RESULT", r#"{"POWER2":"ON"}"#, false);
    let ev = rig.next(None, "switch@1").await;
    assert_eq!(ev.thing_id, relay2.thing_id);
    assert_eq!(ev.payload["on"], json!(true));
    // A RESULT about something else says nothing about the relays.
    rig.broker
        .publish_str("stat/tasmota_D4E5F6/RESULT", r#"{"Dimmer":40}"#, false);
    let after = rig.drain().await;
    assert!(!after.iter().any(|e| e.schema == schema("switch@1")));

    rig.request(&relay1, "switch@1", json!({"on": true})).await;
    assert_eq!(rig.published("cmnd/tasmota_D4E5F6/POWER1"), vec!["ON"]);

    rig.broker.publish_str(
        "tasmota/discovery/A1B2C3D4E5F6/sensors",
        r#"{"sn":{"Time":"2026-01-01T00:00:00","AM2301":{"Temperature":21.5,"Humidity":40.0},
            "ENERGY":{"Power":12.5,"Total":3.25},"TempUnit":"C"},"ver":1}"#,
        true,
    );
    for _ in 0..4 {
        rig.next(None, "mqtt.thing.mounted@1").await;
    }
    assert_eq!(rig.adapter.mounted_things().len(), 6);
    rig.broker.publish_str(
        "tele/tasmota_D4E5F6/SENSOR",
        r#"{"Time":"2026-01-01T00:01:00","AM2301":{"Temperature":22.0,"Humidity":41.0},"ENERGY":{"Power":13.0,"Total":3.5}}"#,
        false,
    );
    approx(
        &rig.next(None, "temperature@1").await.payload["celsius"],
        22.0,
    );

    // The device going away removes everything it announced.
    rig.broker
        .publish_str("tasmota/discovery/A1B2C3D4E5F6/config", "", true);
    for _ in 0..6 {
        rig.next(None, "mqtt.thing.unmounted@1").await;
    }
    assert!(rig.adapter.mounted_things().is_empty());
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn tasmota_lights_and_shutters_project_onto_light_and_cover_traits() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    rig.broker.publish_str(
        "tasmota/discovery/0011223344AA/config",
        r#"{"dn":"Hall","fn":["Hall Light","Hall Shutter",null,null,null,null,null,null],"hn":"hall",
            "mac":"0011223344AA","ofln":"Offline","onln":"Online","state":["OFF","ON","TOGGLE","HOLD"],
            "t":"hall","ft":"%prefix%/%topic%/","tp":["cmnd","stat","tele"],"rl":[2,3,0,0,0,0,0,0],
            "so":{"4":0,"17":0},"lt_st":5,"ver":1}"#,
        true,
    );
    let a = rig.next(None, "mqtt.thing.mounted@1").await;
    let b = rig.next(None, "mqtt.thing.mounted@1").await;
    let (light, shutter) = if a.payload["component"] == json!("light") {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(shutter.payload["component"], json!("cover"));
    rig.broker.publish_str(
        "stat/hall/RESULT",
        r#"{"POWER1":"ON","Dimmer":60,"HSBColor":"240,100,60","CT":250}"#,
        false,
    );
    approx(
        &rig.next(Some(light.thing_id), "brightness@1").await.payload["level"],
        0.6,
    );
    approx(
        &rig.next(Some(light.thing_id), "color@1").await.payload["hue"],
        240.0,
    );
    rig.request(&light, "brightness@1", json!({"level": 0.25}))
        .await;
    assert_eq!(rig.published("cmnd/hall/Dimmer"), vec!["25"]);

    rig.pin(shutter.thing_id);
    rig.request(&shutter, "cover@1", json!({"action": "close"}))
        .await;
    rig.request(&shutter, "cover@1", json!({"position": 0.4}))
        .await;
    assert_eq!(rig.published("cmnd/hall/Backlog"), vec!["ShutterClose1"]);
    assert_eq!(rig.published("cmnd/hall/ShutterPosition1"), vec!["40"]);
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn availability_any_mode_is_online_while_one_topic_is() {
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    let sw = rig
        .mount(
            "homeassistant/switch/dual/config",
            r#"{"unique_id":"dual","command_topic":"d/set","state_topic":"d/state",
                "availability_mode":"any",
                "availability":[{"topic":"d/a"},{"topic":"d/b","payload_available":"up","payload_not_available":"down"}]}"#,
        )
        .await;
    let status = |ev: Event| ev.payload["status"].clone();
    rig.broker.publish_str("d/a", "offline", false);
    assert_eq!(
        status(rig.next(Some(sw.thing_id), "availability@1").await),
        json!("down")
    );
    rig.broker.publish_str("d/b", "up", false);
    assert_eq!(
        status(rig.next(Some(sw.thing_id), "availability@1").await),
        json!("up")
    );
    rig.broker.publish_str("d/a", "offline", false);
    assert_eq!(
        status(rig.next(Some(sw.thing_id), "availability@1").await),
        json!("up")
    );
    rig.broker.publish_str("d/b", "down", false);
    assert_eq!(
        status(rig.next(Some(sw.thing_id), "availability@1").await),
        json!("down")
    );
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn zigbee2mqtt_entities_are_skipped_when_the_zigbee_integration_owns_the_bridge() {
    let z2m_light = r#"{"unique_id":"0x00158d0001a2b3c4_light_zigbee2mqtt","command_topic":"zigbee2mqtt/lamp/set",
        "state_topic":"zigbee2mqtt/lamp","schema":"json",
        "origin":{"name":"Zigbee2MQTT","sw":"2.1.0"},
        "device":{"identifiers":["zigbee2mqtt_0x00158d0001a2b3c4"],"via_device":"zigbee2mqtt_bridge_0x00124b0024c2"}}"#;
    let z2m_device = r#"{"dev":{"ids":["zigbee2mqtt_0xabc"]},"o":{"name":"Zigbee2MQTT"},
        "cmps":{"plug":{"p":"switch","uniq_id":"0xabc_switch_zigbee2mqtt","cmd_t":"zigbee2mqtt/plug/set"}}}"#;
    let zwave = r#"{"unique_id":"zwave_4_switch","command_topic":"zwave/4/set","origin":{"name":"Z-Wave JS UI"}}"#;
    let tasmota = r#"{"unique_id":"tasmota_plug","command_topic":"tasmota/plug/set","origin":{"name":"Tasmota"}}"#;

    // By default every entity is mounted, Zigbee2MQTT's included.
    let rig = Rig::start(MqttAdapterConfig::default()).await;
    rig.mount(
        "homeassistant/light/0x00158d0001a2b3c4/light/config",
        z2m_light,
    )
    .await;
    rig.sup.shutdown_all();

    // With the Zigbee integration owning Zigbee2MQTT, its entities are skipped, whether
    // announced per component or per device; other bridges still mount.
    let rig = Rig::start(MqttAdapterConfig {
        skip_z2m_bridge_devices: true,
        ignore_origin_prefixes: vec!["z-wave".to_string()],
        ..MqttAdapterConfig::default()
    })
    .await;
    rig.broker.publish_str(
        "homeassistant/light/0x00158d0001a2b3c4/light/config",
        z2m_light,
        true,
    );
    rig.broker
        .publish_str("homeassistant/device/0xabc/config", z2m_device, true);
    rig.broker
        .publish_str("homeassistant/switch/zwave_4/config", zwave, true);
    let mounted = rig
        .mount("homeassistant/switch/tasmota_plug/config", tasmota)
        .await;
    assert_eq!(mounted.payload["unique_id"], json!("tasmota_plug"));
    let _ = rig.drain().await;
    let ids: Vec<String> = rig
        .adapter
        .mounted_things()
        .into_iter()
        .map(|t| t.unique_id)
        .collect();
    assert_eq!(ids, vec!["tasmota_plug".to_string()]);
    assert!(rig
        .broker
        .subscriptions_for(1)
        .iter()
        .all(|t| !t.starts_with("zigbee2mqtt/")));
    rig.sup.shutdown_all();
}

#[tokio::test]
async fn with_legacy_schemas_off_only_the_standard_traits_are_spoken() {
    let rig = Rig::start(MqttAdapterConfig {
        emit_legacy_schemas: false,
        ..MqttAdapterConfig::default()
    })
    .await;
    let sw = rig
        .mount(
            "homeassistant/switch/kettle/config",
            r#"{"unique_id":"kettle","command_topic":"kettle/set","state_topic":"kettle/state"}"#,
        )
        .await;
    rig.broker.publish_str("kettle/state", "ON", false);
    let facts = rig.drain().await;
    assert!(facts.iter().any(|e| e.schema == schema("switch@1")));
    assert!(!facts.iter().any(|e| e.schema == schema("switch.state@1")));
    let resp = rig
        .request(&sw, "switch.command.request@1", json!({"on": false}))
        .await;
    assert_eq!(resp.payload["ok"], json!(false));
    assert!(rig.published("kettle/set").is_empty());
    rig.sup.shutdown_all();
}
