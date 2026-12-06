//! The demo thermostat takes what a routine or the hub's own commands send: a mode in words
//! and a temperature in Celsius.

use simulated_home::{start_simulated_home, SimulatedHomeConfig};
use serde_json::json;
use totem_core::{EventKind, Origin, Path, PrincipalId, SchemaName, Event};

const THERMOSTAT: &str = "/simulated/rooms/living-room/thermostat";

#[tokio::test]
async fn the_demo_thermostat_takes_a_mode_in_words() {
    let home = start_simulated_home(SimulatedHomeConfig {
        bind: "127.0.0.1:0".parse().expect("loopback"),
        homekit_port: 0,
        tick_ms: 3_600_000,
        ..SimulatedHomeConfig::default()
    })
    .await
    .expect("the demo hub starts");
    let path = Path::new(THERMOSTAT).expect("path");
    let thing = home.bus.paths().resolve(&path).expect("mounted");
    let target_mode = || {
        home.house.lock().devices().iter().find(|d| d.path == path).expect("thermostat").state.target_mode
    };
    for (payload, mode) in [
        (json!({ "mode": "off" }), 0),
        (json!({ "mode": "cool" }), 2),
        (json!({ "mode": "auto" }), 3),
        (json!({ "mode": "heat", "target_celsius": 22.0 }), 1),
    ] {
        let request = Event::request(
            thing,
            path.clone(),
            SchemaName::parse("thermostat@1").expect("schema"),
            payload.clone(),
            5_000,
            PrincipalId::root(),
            Origin::Human,
        );
        let answer = home.bus.request(request).await.expect("answered");
        assert!(matches!(answer.kind, EventKind::Response { .. }), "{payload}: {answer:?}");
        assert_ne!(answer.payload.get("ok"), Some(&json!(false)), "{payload}: {}", answer.payload);
        assert_eq!(target_mode(), mode, "{payload}");
    }
    home.shutdown().await;
}
