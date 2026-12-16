//! End-to-end proof of the Adaptive Lighting adapter through a real `wrath-core` bus.
//!
//! A stub light owner answers the three actuation schemas and can also publish a human change
//! on demand. The Adaptive Lighting adapter is mounted beside it, exactly as a daemon would.

mod common;

use std::time::Duration;

use serde_json::json;
use wrath_adapter_adaptive_lighting::schemas;
use wrath_adapter_adaptive_lighting::AdaptiveLightingConfig;
use wrath_adapter_adaptive_lighting::LightConfig;
use wrath_adapter_adaptive_lighting::ZoneConfig;
use wrath_adapter_sdk::schemas::{brightness, color_temp, switch};
use wrath_adapter_sdk::wrath_core::PrincipalId;
use wrath_adapter_sdk::TestHarness;

use crate::common::StubLightState;

const LAMP_A: &str = "/lights/lamp_a";
const LAMP_B: &str = "/lights/lamp_b";
const ZONE: &str = "/adaptive/living";

/// A live rig: the harness, the stub owner and the owner's principal.
struct Fixture {
    harness: TestHarness,
    stub: StubLightState,
    stub_principal: PrincipalId,
}

impl Fixture {
    /// Emits a light state Fact as the stub owner.
    fn light_fact(
        &self,
        path: &str,
        schema: wrath_adapter_sdk::wrath_core::SchemaName,
        payload: serde_json::Value,
    ) {
        common::light_fact(&self.harness, &self.stub_principal, path, schema, payload)
            .expect("light fact emits");
    }
}

/// Boots a two-light home with LAMP_A on and LAMP_B off, then mounts the adapter.
async fn fixture(config: AdaptiveLightingConfig) -> Fixture {
    let harness = TestHarness::new();
    let (stub_app, stub, stub_principal) =
        common::stub_lights("stub-lights", "/lights", &[LAMP_A, LAMP_B])
            .expect("stub light owner builds");
    harness.mount_app(stub_app).await.expect("stub mounts");

    // The world before the adapter starts: a low morning sun and retained light state.
    common::emit_sun(&harness, "/astronomy/sun", 6.0, true).expect("sun emits");
    common::light_fact(
        &harness,
        &stub_principal,
        LAMP_A,
        switch(),
        json!({ "on": true }),
    )
    .expect("lamp A switch");
    common::light_fact(
        &harness,
        &stub_principal,
        LAMP_A,
        brightness(),
        json!({ "level": 1.0 }),
    )
    .expect("lamp A brightness");
    common::light_fact(
        &harness,
        &stub_principal,
        LAMP_A,
        color_temp(),
        json!({ "kelvin": 2_700 }),
    )
    .expect("lamp A colour temperature");
    common::light_fact(
        &harness,
        &stub_principal,
        LAMP_B,
        switch(),
        json!({ "on": false }),
    )
    .expect("lamp B switch");

    let app = wrath_adapter_adaptive_lighting::build_adapter(config)
        .expect("adaptive lighting adapter builds");
    harness.mount_app(app).await.expect("adapter mounts");

    Fixture {
        harness,
        stub,
        stub_principal,
    }
}

#[tokio::test]
async fn restart_keeps_sleep_disabled_zones_and_manual_overrides() {
    let file = std::env::temp_dir().join(format!("lighting-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let mut config = common::config();
    config.state_file = Some(file.clone());
    let first = fixture(config.clone()).await;
    first.stub.wait_for(LAMP_A, "brightness@1", 1).await;
    first.light_fact(LAMP_A, brightness(), json!({"level":0.9}));
    common::fact_where(&first.harness, ZONE, schemas::zone(), |value| value["overridden_lights"] == 1).await;
    for command in [json!({"action":"set_zone_enabled","zone":"living","enabled":false}), json!({"action":"set_sleep_mode","sleep":true})] {
        let response = first.harness.request(ZONE, schemas::request(), command).await.unwrap();
        assert_eq!(response.payload["ok"], true);
    }
    first.harness.shutdown();
    let next = fixture(config).await;
    let zone = common::retained(&next.harness, ZONE, &schemas::zone()).unwrap();
    assert_eq!(zone["enabled"], false);
    assert_eq!(zone["sleep_mode"], true);
    assert_eq!(zone["overridden_lights"], 1);
    assert_eq!(next.stub.count(LAMP_A, "brightness@1"), 0);
    std::fs::remove_file(file).unwrap();
}

#[tokio::test]
async fn explicit_lights_outside_the_room_glob_receive_all_three_reports() {
    let mut config = common::config();
    config.light_glob = "/other/**".into();
    let fixture = fixture(config).await;
    fixture.stub.wait_for(LAMP_A, "color_temp@1", 1).await;
    fixture.stub.wait_for(LAMP_A, "brightness@1", 1).await;
}

#[tokio::test]
async fn a_light_answers_the_colour_request_before_receiving_brightness() {
    use wrath_adapter_adaptive_lighting::Capability;
    use wrath_adapter_sdk::wrath_core::{
        DeliveryClass, EventKind, GrantTarget, Path, Route, RouteFilter, SchemaPattern,
        SubscriberClass,
    };

    let mut config = common::config();
    config.zones[0].lights[1] = LightConfig::new(LAMP_B)
        .with_color_temp(Capability::Yes)
        .with_brightness(Capability::Yes);
    let fixture = fixture(config).await;
    let events = fixture.harness.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(Path::new(LAMP_B).unwrap()),
            SchemaPattern::Any,
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 16 },
    ));
    fixture.light_fact(LAMP_B, switch(), json!({"on": true}));
    let mut answered = false;
    tokio::time::timeout(common::WAIT, async {
        while let Some(delivery) = events.recv().await {
            let event = delivery.event;
            match event.kind {
                EventKind::Response { .. } if event.schema == color_temp() => answered = true,
                EventKind::Request { .. } if event.schema == brightness() => {
                    assert!(answered, "brightness raced the colour request");
                    return;
                }
                _ => {}
            }
        }
        panic!("light subscription closed");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_low_sun_reaches_on_lights_and_never_touches_an_off_light() {
    let fixture = fixture(common::config()).await;

    let brightness_requests = fixture.stub.wait_for(LAMP_A, "brightness@1", 1).await;
    assert_eq!(
        brightness_requests[0].payload,
        json!({ "level": 0.482 }),
        "six degrees of elevation is about 0.482 brightness"
    );

    let color_requests = fixture.stub.wait_for(LAMP_A, "color_temp@1", 1).await;
    assert_eq!(color_requests[0].payload["kelvin"], json!(3_362));
    assert_eq!(color_requests[0].payload["mireds"], json!(297));

    assert_eq!(
        fixture.stub.count(LAMP_B, "brightness@1"),
        0,
        "an off light must never be commanded"
    );
    assert_eq!(fixture.stub.count(LAMP_B, "color_temp@1"), 0);

    let status = common::fact_where(&fixture.harness, ZONE, schemas::zone(), |payload| {
        payload["target_kelvin"] == json!(3_362) && payload["active_lights"] == json!(1)
    })
    .await;
    assert_eq!(status.payload["zone"], json!("living"));
    assert_eq!(status.payload["enabled"], json!(true));
    assert_eq!(status.payload["sleep_mode"], json!(false));
    assert_eq!(status.payload["light_count"], json!(2));
    assert_eq!(status.payload["active_lights"], json!(1));
    assert_eq!(status.payload["target_brightness"], json!(0.482));
    assert_eq!(status.payload["solar_elevation"], json!(6.0));
}

#[tokio::test]
async fn a_human_change_pauses_adaptation_until_the_light_cycles() {
    let fixture = fixture(common::config()).await;
    let before = fixture.stub.count(LAMP_A, "brightness@1");

    fixture.light_fact(LAMP_A, brightness(), json!({ "level": 0.9 }));

    // Wait until the adapter has folded the human Fact and published the override status.
    let status = common::fact_where(&fixture.harness, ZONE, schemas::zone(), |payload| {
        payload["overridden_lights"] == json!(1)
    })
    .await;
    assert_eq!(status.payload["overridden_lights"], json!(1));

    // A fresh evaluation must not command an overridden light.
    common::emit_tick(&fixture.harness, "/adapters/clock/adaptive", 1).expect("tick emits");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fixture.stub.count(LAMP_A, "brightness@1"),
        before,
        "a manual override must pause adaptation"
    );

    // Off -> on explicitly clears the override and forces a fresh Request.
    fixture.light_fact(LAMP_A, switch(), json!({ "on": false }));
    fixture.light_fact(LAMP_A, switch(), json!({ "on": true }));
    fixture
        .stub
        .wait_for(LAMP_A, "brightness@1", before + 1)
        .await;
}

#[tokio::test]
async fn an_explicit_reset_clears_a_manual_override() {
    let fixture = fixture(common::config()).await;
    let before = fixture.stub.count(LAMP_A, "brightness@1");

    fixture.light_fact(LAMP_A, brightness(), json!({ "level": 0.9 }));
    common::fact_where(&fixture.harness, ZONE, schemas::zone(), |payload| {
        payload["overridden_lights"] == json!(1)
    })
    .await;

    let response = fixture
        .harness
        .request(
            ZONE,
            schemas::request(),
            json!({ "action": "reset_override", "path": LAMP_A }),
        )
        .await
        .expect("reset command answers");
    assert_eq!(response.payload["ok"], json!(true));

    fixture
        .stub
        .wait_for(LAMP_A, "brightness@1", before + 1)
        .await;
}

#[tokio::test]
async fn sleep_mode_uses_the_sleep_target_and_a_disabled_zone_stops_requests() {
    let fixture = fixture(common::config()).await;
    fixture.stub.wait_for(LAMP_A, "brightness@1", 1).await;

    let response = fixture
        .harness
        .request(
            ZONE,
            schemas::request(),
            json!({ "action": "set_sleep_mode", "sleep": true }),
        )
        .await
        .expect("sleep command answers");
    assert_eq!(response.payload["sleep_mode"], json!(true));

    let sleep_brightness = fixture
        .stub
        .wait_for_where(LAMP_A, "brightness@1", |payload| {
            payload["level"] == json!(0.1)
        })
        .await;
    assert_eq!(sleep_brightness["level"], json!(0.1));
    let sleep_color = fixture
        .stub
        .wait_for_where(LAMP_A, "color_temp@1", |payload| {
            payload["kelvin"] == json!(2_000)
        })
        .await;
    assert_eq!(sleep_color["kelvin"], json!(2_000));

    let status = common::fact_where(&fixture.harness, ZONE, schemas::zone(), |payload| {
        payload["sleep_mode"] == json!(true)
    })
    .await;
    assert_eq!(status.payload["target_kelvin"], json!(2_000));

    fixture
        .harness
        .request(
            ZONE,
            schemas::request(),
            json!({ "action": "set_zone_enabled", "zone": "living", "enabled": false }),
        )
        .await
        .expect("zone command answers");

    let paused = fixture.stub.count(LAMP_A, "brightness@1");
    common::emit_tick(&fixture.harness, "/adapters/clock/adaptive", 2).expect("tick emits");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fixture.stub.count(LAMP_A, "brightness@1"),
        paused,
        "a disabled zone must stop adaptation"
    );

    let status = common::fact_where(&fixture.harness, ZONE, schemas::zone(), |payload| {
        payload["enabled"] == json!(false)
    })
    .await;
    assert_eq!(status.payload["enabled"], json!(false));
}

#[tokio::test]
async fn an_unknown_zone_command_is_rejected() {
    let fixture = fixture(common::config()).await;
    let response = fixture
        .harness
        .request(
            ZONE,
            schemas::request(),
            json!({ "action": "set_zone_enabled", "zone": "missing", "enabled": false }),
        )
        .await
        .expect("the bus answers a rejected command");
    assert_eq!(response.payload["ok"], json!(false));
    assert_eq!(response.payload["code"], json!("invalid_command"));
}

/// A tiny configuration check that the public builder accepts the config this suite uses.
#[test]
fn the_public_configuration_builds() {
    let config = AdaptiveLightingConfig::new("/adaptive")
        .with_zone(ZoneConfig::new("living", vec![LightConfig::new(LAMP_A)]));
    assert!(config.validate().is_ok());
}

#[tokio::test]
async fn scoped_rooms_follow_a_non_ascii_room_and_late_mounts() {
    use wrath_adapter_sdk::layout::{HomeLayout, LAYOUT_PATH, LAYOUT_SCHEMA};
    use wrath_adapter_sdk::wrath_core::{Schema, SchemaName};
    use wrath_routines::rooms::{assign_room, create_room};
    let harness = TestHarness::new();
    let layout = SchemaName::parse(LAYOUT_SCHEMA).unwrap();
    let path = LAYOUT_PATH;
    harness
        .register_schema(Schema::new(layout.clone(), json!({})).with_retained(true))
        .unwrap();
    harness
        .register_thing(path, vec![layout.clone()], vec![])
        .unwrap();
    let mut home = HomeLayout::default();
    let room = create_room(&mut home, &[], "Gästrum").unwrap();
    for lamp in [LAMP_A, "/late/lamp"] {
        assign_room(&mut home, &[], lamp, Some(&room.id)).unwrap();
    }
    harness.emit(path, layout.clone(), json!(home)).unwrap();
    let (app, first, owner) = common::stub_lights("first", "/lights", &[LAMP_A, LAMP_B]).unwrap();
    harness.mount_app(app).await.unwrap();
    common::emit_sun(&harness, "/astronomy/sun", 6.0, true).unwrap();
    for lamp in [LAMP_A, LAMP_B] {
        common::light_fact(&harness, &owner, lamp, switch(), json!({"on":true})).unwrap();
    }
    let zone = serde_json::from_value(json!({"name":"living","rooms":["Gästrum"]})).unwrap();
    let config = AdaptiveLightingConfig::new("/adaptive").with_zone(zone);
    harness
        .mount_app(wrath_adapter_adaptive_lighting::build_adapter(config).unwrap())
        .await
        .unwrap();
    first.wait_for(LAMP_A, "brightness@1", 1).await;
    let (app, late, owner) = common::stub_lights("late", "/late", &["/late/lamp"]).unwrap();
    harness.mount_app(app).await.unwrap();
    common::light_fact(&harness, &owner, "/late/lamp", switch(), json!({"on":true})).unwrap();
    late.wait_for("/late/lamp", "color_temp@1", 1).await;
    assert_eq!(first.count(LAMP_B, "brightness@1"), 0);
    home.rooms[0].name = "Office".into();
    assign_room(&mut home, &[], LAMP_A, None).unwrap();
    harness.emit(path, layout, json!(home)).unwrap();
    common::fact_where(&harness, ZONE, schemas::zone(), |p| {
        p["light_count"] == 1 && p["active_lights"] == 1
    })
    .await;
    let answer = harness
        .request(
            ZONE,
            schemas::request(),
            json!({"action":"reset_override","path":"/late/lamp"}),
        )
        .await
        .unwrap();
    assert_eq!(answer.payload["ok"], true);
}
