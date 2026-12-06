//! The demo home brought into a hub through the HomeKit accessories integration.
//!
//! The demo offers one device of each kind over the Apple Home protocol. A hub that pairs
//! with it must read every device as the demo has it, and every change the hub sends must
//! reach the demo's device.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use simulated_home::{start_simulated_home, DeviceState, RunningSimulatedHome, SimulatedHomeConfig};
use totem_adapter_homekit_controller::{
    HomeKitControllerAdapter, HomeKitControllerConfig, InMemoryControllerStore,
};
use totem_adapter_sdk::TestHarness;
use totem_core::{EventKind, SchemaName};

/// Bounds every wait so a broken build fails instead of hanging; never asserted on.
const WAIT: Duration = Duration::from_secs(20);

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("valid schema")
}

async fn demo() -> RunningSimulatedHome {
    start_simulated_home(SimulatedHomeConfig {
        bind: "127.0.0.1:0".parse().expect("loopback"),
        homekit_port: 0,
        // The simulation never ticks during a test: only requests change the demo.
        tick_ms: 3_600_000,
        ..SimulatedHomeConfig::default()
    })
    .await
    .expect("the demo hub starts")
}

async fn hub(home: &RunningSimulatedHome) -> (TestHarness, HomeKitControllerAdapter) {
    let harness = TestHarness::new();
    let config = HomeKitControllerConfig::new(home.homekit_addr)
        .with_setup_code(home.setup_code.clone())
        .with_accessory_label("demo");
    let store = Arc::new(InMemoryControllerStore::new("totem-hub-test").expect("store"));
    let controller = HomeKitControllerAdapter::build(config, store).expect("controller");
    harness.mount_app(controller.app()).await.expect("mount");
    tokio::time::timeout(WAIT, controller.wait_synced())
        .await
        .expect("synced in time")
        .expect("synced");
    (harness, controller)
}

/// The demo's own state of the device called `name`.
fn demo_state(home: &RunningSimulatedHome, name: &str) -> DeviceState {
    home.house
        .lock()
        .devices()
        .iter()
        .find(|device| device.display_name == name)
        .unwrap_or_else(|| panic!("the demo has {name}"))
        .state
        .clone()
}

/// What the hub holds now for `path` under `schema`.
fn held(harness: &TestHarness, path: &str, schema_name: &str) -> Value {
    let thing = harness
        .bus()
        .paths()
        .resolve(&totem_core::Path::new(path).expect("path"))
        .unwrap_or_else(|| panic!("the hub has {path}"));
    harness
        .bus()
        .retained_event(thing, &schema(schema_name))
        .unwrap_or_else(|| panic!("the hub holds {schema_name} for {path}"))
        .payload
}

/// Waits for the hub's report of `path` under `schema` to satisfy `done`.
async fn report_until(
    harness: &TestHarness,
    path: &str,
    schema_name: &str,
    done: impl Fn(&Value) -> bool,
) -> Value {
    let now = held(harness, path, schema_name);
    if done(&now) {
        return now;
    }
    loop {
        let fact = harness
            .next_fact_matching(path, schema(schema_name), WAIT)
            .await
            .unwrap_or_else(|e| {
                panic!("{path} {schema_name} never reached the state: {e}; it holds {}", held(harness, path, schema_name))
            });
        if done(&fact.payload) {
            return fact.payload;
        }
    }
}

async fn send(harness: &TestHarness, path: &str, schema_name: &str, payload: Value) -> Value {
    let answer = harness
        .request(path, schema(schema_name), payload.clone())
        .await
        .unwrap_or_else(|e| panic!("{path} {payload} is answered: {e}"));
    assert!(
        matches!(answer.kind, EventKind::Response { .. }),
        "{path} {payload} was refused: {answer:?}"
    );
    assert_ne!(answer.payload.get("ok"), Some(&json!(false)), "{path} {payload}: {}", answer.payload);
    answer.payload
}

#[tokio::test]
async fn a_thermostat_that_reached_its_target_still_heats_and_its_mode_is_set_both_ways() {
    let home = demo().await;
    let (harness, _controller) = hub(&home).await;
    const T: &str = "/homekit/thermostat";

    let demo = demo_state(&home, "Thermostat");
    let first = held(&harness, T, "thermostat@1");
    assert_eq!(first["mode"], json!("heat"), "{first}");
    assert_eq!(first["target_celsius"], json!(demo.target_temp), "{first}");
    // The demo reports its room temperature when it moved by more than 0.3 degrees.
    let current = first["current_celsius"].as_f64().expect("a room temperature");
    assert!((current - demo.celsius).abs() < 0.31, "{first}");
    assert_eq!(first["display_units"], json!("celsius"), "{first}");
    assert_eq!(first["hvac_action"], json!("heating"), "{first}");

    // The room reaches the target: the thermostat is still set to heat, it is idle.
    let reached = (demo.celsius * 10.0).round() / 10.0;
    send(&harness, T, "thermostat@1", json!({ "target_celsius": reached })).await;
    let idle = report_until(&harness, T, "thermostat@1", |p| p["hvac_action"] == json!("idle")).await;
    assert_eq!(idle["mode"], json!("heat"), "a thermostat at its target is not off: {idle}");
    assert_eq!(idle["target_celsius"], json!(reached), "{idle}");

    for (mode, code) in [("cool", 2), ("auto", 3), ("off", 0), ("heat", 1)] {
        send(&harness, T, "thermostat@1", json!({ "mode": mode })).await;
        assert_eq!(demo_state(&home, "Thermostat").target_mode, code, "the demo is set to {mode}");
        let now = report_until(&harness, T, "thermostat@1", |p| p["mode"] == json!(mode)).await;
        assert_eq!(now["mode"], json!(mode));
    }
    let off_now = demo_state(&home, "Thermostat");
    assert_eq!(off_now.target_mode, 1);

    send(&harness, T, "thermostat@1", json!({ "target_celsius": 24.0 })).await;
    assert_eq!(demo_state(&home, "Thermostat").target_temp, 24.0);
    let heating = report_until(&harness, T, "thermostat@1", |p| p["hvac_action"] == json!("heating")).await;
    assert_eq!((heating["mode"].clone(), heating["target_celsius"].clone()), (json!("heat"), json!(24.0)));

    send(&harness, T, "thermostat@1", json!({ "display_units": "fahrenheit" })).await;
    assert_eq!(demo_state(&home, "Thermostat").display_units, 1);
    report_until(&harness, T, "thermostat@1", |p| p["display_units"] == json!("fahrenheit")).await;
    home.shutdown().await;
}

/// What the hub reports for a device is what it takes back: a scene saved from it puts it
/// back as it was, and nothing it reports is refused.
async fn takes_back_what_it_reports(harness: &TestHarness, path: &str, schema_name: &str) {
    let reported = held(harness, path, schema_name);
    send(harness, path, schema_name, reported).await;
}

#[tokio::test]
async fn fans_blinds_and_thermostats_take_every_setting_they_report() {
    let home = demo().await;
    let (harness, _controller) = hub(&home).await;
    const FAN: &str = "/homekit/ceiling-fan";
    const BLINDS: &str = "/homekit/blinds";
    const T: &str = "/homekit/thermostat";

    send(&harness, FAN, "fan@1", json!({ "on": true, "speed": 60.0 })).await;
    let fan = demo_state(&home, "Ceiling Fan");
    assert!(fan.on);
    assert_eq!(fan.speed, 60);
    send(&harness, FAN, "fan@1", json!({ "swing": true, "direction": "counter_clockwise" })).await;
    let fan = demo_state(&home, "Ceiling Fan");
    assert!(fan.swing, "the demo fan swings");
    assert_eq!(fan.direction, 1, "the demo fan turns the other way");
    let reported = report_until(&harness, FAN, "fan@1", |p| p["swing"] == json!(true)).await;
    assert_eq!(reported["direction"], json!("counter_clockwise"), "{reported}");
    assert_eq!(reported["on"], json!(true), "{reported}");
    takes_back_what_it_reports(&harness, FAN, "fan@1").await;

    send(&harness, BLINDS, "blind@1", json!({ "target_position": 0.7 })).await;
    assert_eq!(demo_state(&home, "Blinds").blind_target, 70);
    send(&harness, BLINDS, "blind@1", json!({ "tilt": 1.0 })).await;
    assert_eq!(demo_state(&home, "Blinds").tilt_target, 90, "the demo blinds tilt fully");
    let reported = report_until(&harness, BLINDS, "blind@1", |p| p["target_tilt"] == json!(1.0)).await;
    assert_eq!(reported["target_position"], json!(0.7), "{reported}");
    takes_back_what_it_reports(&harness, BLINDS, "blind@1").await;

    let thermostat = demo_state(&home, "Thermostat");
    let reported = held(&harness, T, "thermostat@1");
    let humidity = reported["humidity_percent"].as_f64().expect("a humidity");
    assert!((humidity - thermostat.humidity).abs() < 2.1, "the demo's own humidity: {reported}");
    send(&harness, T, "thermostat@1", json!({ "heating_threshold_celsius": 19.0, "cooling_threshold_celsius": 26.0 })).await;
    let thermostat = demo_state(&home, "Thermostat");
    assert_eq!((thermostat.heating_threshold, thermostat.cooling_threshold), (19.0, 26.0));
    report_until(&harness, T, "thermostat@1", |p| p["heating_threshold_celsius"] == json!(19.0)).await;
    takes_back_what_it_reports(&harness, T, "thermostat@1").await;
    home.shutdown().await;
}

#[tokio::test]
async fn every_reading_is_the_demo_s_own() {
    let home = demo().await;
    let (harness, _controller) = hub(&home).await;
    let close = |a: &Value, b: f64| (a.as_f64().expect("a number") - b).abs() < 0.31;

    let climate = demo_state(&home, "Climate Sensor");
    let temperature = held(&harness, "/homekit/climate-sensor", "temperature@1");
    assert!(close(&temperature["celsius"], climate.celsius), "{temperature}");
    let humidity = held(&harness, "/homekit/climate-sensor", "humidity@1");
    assert!((humidity["percent"].as_f64().expect("a number") - climate.humidity).abs() < 2.1, "{humidity}");

    let motion = demo_state(&home, "Motion Sensor");
    assert_eq!(held(&harness, "/homekit/motion-sensor", "motion@1")["detected"], json!(motion.detected));
    assert_eq!(held(&harness, "/homekit/motion-sensor", "battery@1")["level"], json!(motion.battery_level));

    let contact = demo_state(&home, "Patio Door Contact");
    assert_eq!(held(&harness, "/homekit/patio-door-contact", "contact@1")["open"], json!(contact.open));
    let occupancy = demo_state(&home, "Occupancy Sensor");
    assert_eq!(held(&harness, "/homekit/occupancy-sensor", "occupancy@1")["occupied"], json!(occupancy.occupied));
    for (name, path, schema_name) in [
        ("Smoke Sensor", "/homekit/smoke-sensor", "smoke@1"),
        ("Carbon Monoxide Sensor", "/homekit/carbon-monoxide-sensor", "co@1"),
        ("Leak Sensor", "/homekit/leak-sensor", "leak@1"),
    ] {
        assert_eq!(held(&harness, path, schema_name)["detected"], json!(demo_state(&home, name).detected), "{name}");
    }
    let bulb = demo_state(&home, "Colour Bulb");
    let color = held(&harness, "/homekit/color-bulb", "color@1");
    assert_eq!(color["hue"], json!(bulb.hue), "{color}");
    assert_eq!(color["saturation"], json!(bulb.saturation / 100.0), "the bulb's own saturation: {color}");
    let lock = demo_state(&home, "Front Door Lock");
    assert_eq!(held(&harness, "/homekit/front-door-lock", "lock@1")["locked"], json!(lock.locked));
    let garage = demo_state(&home, "Garage Door");
    assert_eq!(held(&harness, "/homekit/garage-door", "cover@1")["state"], json!(garage.cover_state.as_str()));
    let outlet = demo_state(&home, "Counter Outlet");
    assert_eq!(held(&harness, "/homekit/counter-outlet", "outlet@1")["on"], json!(outlet.on));
    home.shutdown().await;
}
