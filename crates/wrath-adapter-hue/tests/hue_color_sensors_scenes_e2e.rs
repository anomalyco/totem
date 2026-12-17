//! End-to-end test for Hue colour, colour temperature, sensors, buttons and scenes.
//!
//! Runs the real adapter on a hardened `wrath-core` bus ([`TestHarness`]) against an in-process
//! `axum` mock of a CLIP v2 bridge serving `GET /clip/v2/resource/{type}`,
//! `PUT /clip/v2/resource/{type}/{id}` and the `GET /eventstream/clip/v2` SSE stream. The mock
//! listens on loopback over plain HTTP, the transport the adapter allows only for the local
//! machine; the TLS rules for real bridges are covered by the build tests at the end.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as AxumSseEvent, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::{get, put};
use axum::{Json, Router};
use futures_util::stream;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, Notify};
use wrath_adapter_hue::transport::BridgeTransport;
use wrath_adapter_hue::{HueAdapter, HueAdapterConfig, HUE_APP_KEY_HEADER};
use wrath_adapter_sdk::schemas::{self, AdapterErrorPayload};
use wrath_adapter_sdk::{SdkError, TestHarness};
use wrath_core::{Adapter, EventKind, Origin, Path};

const KEY: &str = "test-hue-app-key-color";
const WAIT: Duration = Duration::from_secs(2);

const DEV_LAMP: &str = "10000000-0000-4000-8000-000000000001";
const DEV_MOTION: &str = "10000000-0000-4000-8000-000000000002";
const DEV_DIMMER: &str = "10000000-0000-4000-8000-000000000003";
const ROOM_LIVING: &str = "10000000-0000-4000-8000-000000000101";
const GROUPED_LIVING: &str = "10000000-0000-4000-8000-000000000201";
const LIGHT_COLOR: &str = "10000000-0000-4000-8000-000000000301";
const SVC_MOTION: &str = "10000000-0000-4000-8000-000000000401";
const SVC_TEMP: &str = "10000000-0000-4000-8000-000000000402";
const SVC_LUX: &str = "10000000-0000-4000-8000-000000000403";
const SVC_POWER_MOTION: &str = "10000000-0000-4000-8000-000000000404";
const SVC_POWER_DIMMER: &str = "10000000-0000-4000-8000-000000000405";
const SCENE_RELAX: &str = "10000000-0000-4000-8000-000000000501";

/// A throwaway self-signed certificate (no private key anywhere) used only to show that a
/// pinned LAN bridge builds.
const TEST_BRIDGE_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBQDCB5qADAgECAgkAkUHDG3SlZI0wCgYIKoZIzj0EAwIwGjEYMBYGA1UEAwwP
aHVlLXRlc3QtYnJpZGdlMCAXDTI2MTIwNzEzNTcwM1oYDzIxMjYxMTEzMTM1NzAz
WjAaMRgwFgYDVQQDDA9odWUtdGVzdC1icmlkZ2UwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASLEp8P/+HPHVk0NQsrOpmID0w86CGKxeCR8Fj0uD7WcH19dEXiQel1
NqvfSW0NRxNLgyJ16LmjpcQWIsZ3MBmXoxMwETAPBgNVHRMBAf8EBTADAQH/MAoG
CCqGSM49BAMCA0kAMEYCIQCqKBGuzU/LxoTYefYK6iAdHD41424ao9ihmp0FVg2P
MwIhAPMcLIFqj9hYliUVrueeg91OlK9T0qXmQlA32g9JbSAw
-----END CERTIFICATE-----
";

fn button_id(control_id: u32) -> String {
    format!("10000000-0000-4000-8000-00000000060{control_id}")
}

#[derive(Debug, Clone, PartialEq)]
struct RecordedPut {
    collection: String,
    id: String,
    body: Value,
}

#[derive(Clone)]
struct MockBridge {
    collections: Arc<BTreeMap<String, Value>>,
    puts: Arc<Mutex<Vec<RecordedPut>>>,
    sse_tx: broadcast::Sender<String>,
    sse_connected: Arc<Notify>,
    sse_active: Arc<AtomicUsize>,
}

impl MockBridge {
    fn authorised(headers: &HeaderMap) -> bool {
        headers
            .get(HUE_APP_KEY_HEADER)
            .and_then(|v| v.to_str().ok())
            == Some(KEY)
    }

    async fn wait_sse_connected(&self) {
        if self.sse_active.load(Ordering::SeqCst) > 0 {
            return;
        }
        tokio::time::timeout(Duration::from_secs(3), self.sse_connected.notified())
            .await
            .expect("the adapter's SSE stream did not connect");
    }

    fn push(&self, frame: Value) {
        let _ = self.sse_tx.send(frame.to_string());
    }

    fn take_puts(&self) -> Vec<RecordedPut> {
        std::mem::take(&mut *self.puts.lock())
    }
}

fn owner(device: &str) -> Value {
    json!({ "rid": device, "rtype": "device" })
}

fn fixtures() -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    map.insert(
        "device".to_string(),
        json!([
            { "id": DEV_LAMP, "metadata": { "name": "Color Lamp Device" },
              "services": [{ "rid": LIGHT_COLOR, "rtype": "light" }] },
            { "id": DEV_MOTION, "metadata": { "name": "Hall Sensor" },
              "services": [{ "rid": SVC_MOTION, "rtype": "motion" },
                           { "rid": SVC_TEMP, "rtype": "temperature" },
                           { "rid": SVC_LUX, "rtype": "light_level" },
                           { "rid": SVC_POWER_MOTION, "rtype": "device_power" }] },
            { "id": DEV_DIMMER, "metadata": { "name": "Bedside Dimmer" },
              "services": [{ "rid": SVC_POWER_DIMMER, "rtype": "device_power" }] }
        ]),
    );
    map.insert(
        "room".to_string(),
        json!([
            { "id": ROOM_LIVING, "metadata": { "name": "Living Room", "archetype": "living_room" },
              "children": [{ "rid": DEV_LAMP, "rtype": "device" }, { "rid": DEV_DIMMER, "rtype": "device" }],
              "services": [{ "rid": GROUPED_LIVING, "rtype": "grouped_light" }] }
        ]),
    );
    map.insert(
        "grouped_light".to_string(),
        json!([{ "id": GROUPED_LIVING, "type": "grouped_light",
                 "on": { "on": false }, "dimming": { "brightness": 25.0 } }]),
    );
    map.insert(
        "light".to_string(),
        json!([
            { "id": LIGHT_COLOR, "type": "light", "owner": owner(DEV_LAMP),
              "metadata": { "name": "Color Lamp", "archetype": "sultan_bulb" },
              "on": { "on": true },
              "dimming": { "brightness": 70.0, "min_dim_level": 0.2 },
              "color_temperature": { "mirek": null, "mirek_valid": false,
                                     "mirek_schema": { "mirek_minimum": 153, "mirek_maximum": 500 } },
              "color": { "xy": { "x": 0.4573, "y": 0.41 },
                         "gamut": { "red": { "x": 0.6915, "y": 0.3083 },
                                    "green": { "x": 0.17, "y": 0.7 },
                                    "blue": { "x": 0.1532, "y": 0.0475 } },
                         "gamut_type": "C" } }
        ]),
    );
    map.insert(
        "motion".to_string(),
        json!([
            { "id": SVC_MOTION, "type": "motion", "owner": owner(DEV_MOTION), "enabled": true,
              "motion": { "motion": true, "motion_valid": true,
                          "motion_report": { "changed": "2026-01-01T00:00:00.000Z", "motion": true } } }
        ]),
    );
    map.insert(
        "temperature".to_string(),
        json!([
            { "id": SVC_TEMP, "type": "temperature", "owner": owner(DEV_MOTION), "enabled": true,
              "temperature": { "temperature": 21.5, "temperature_valid": true } }
        ]),
    );
    map.insert(
        "light_level".to_string(),
        json!([
            { "id": SVC_LUX, "type": "light_level", "owner": owner(DEV_MOTION), "enabled": true,
              "light": { "light_level": 20001, "light_level_valid": true } }
        ]),
    );
    map.insert(
        "device_power".to_string(),
        json!([
            { "id": SVC_POWER_MOTION, "type": "device_power", "owner": owner(DEV_MOTION),
              "power_state": { "battery_state": "normal", "battery_level": 80 } },
            { "id": SVC_POWER_DIMMER, "type": "device_power", "owner": owner(DEV_DIMMER),
              "power_state": { "battery_state": "normal", "battery_level": 64 } }
        ]),
    );
    let buttons: Vec<Value> = (1..=4u32)
        .map(|control_id| {
            json!({ "id": button_id(control_id), "type": "button", "owner": owner(DEV_DIMMER),
                    "metadata": { "control_id": control_id },
                    "button": { "last_event": "short_release" } })
        })
        .collect();
    map.insert("button".to_string(), Value::Array(buttons));
    map.insert(
        "scene".to_string(),
        json!([
            { "id": SCENE_RELAX, "type": "scene",
              "metadata": { "name": "Relax" },
              "group": { "rid": ROOM_LIVING, "rtype": "room" },
              "status": { "active": "inactive" } }
        ]),
    );
    // No `contact` collection: the bridge answers 404 and the adapter must carry on.
    map
}

async fn start_bridge() -> (String, MockBridge) {
    let (sse_tx, _) = broadcast::channel(64);
    let bridge = MockBridge {
        collections: Arc::new(fixtures()),
        puts: Arc::new(Mutex::new(Vec::new())),
        sse_tx,
        sse_connected: Arc::new(Notify::new()),
        sse_active: Arc::new(AtomicUsize::new(0)),
    };
    let router = Router::new()
        .route(
            "/clip/v2/resource/{collection}",
            get(
                |State(st): State<MockBridge>,
                 headers: HeaderMap,
                 AxumPath(collection): AxumPath<String>| async move {
                    if !MockBridge::authorised(&headers) {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    assert!(
                        st.sse_active.load(Ordering::SeqCst) > 0,
                        "discovery must start after SSE opens"
                    );
                    match st.collections.get(&collection) {
                        Some(data) => Json(json!({ "errors": [], "data": data })).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .route(
            "/clip/v2/resource/{collection}/{id}",
            put(
                |State(st): State<MockBridge>,
                 headers: HeaderMap,
                 AxumPath((collection, id)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    if !MockBridge::authorised(&headers) {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    st.puts.lock().push(RecordedPut {
                        collection: collection.clone(),
                        id: id.clone(),
                        body,
                    });
                    Json(json!({ "errors": [], "data": [{ "rid": id, "rtype": collection }] }))
                        .into_response()
                },
            ),
        )
        .route(
            "/eventstream/clip/v2",
            get(
                |State(st): State<MockBridge>, headers: HeaderMap| async move {
                    if !MockBridge::authorised(&headers) {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    let rx = st.sse_tx.subscribe();
                    st.sse_active.fetch_add(1, Ordering::SeqCst);
                    st.sse_connected.notify_waiters();
                    let events = stream::unfold(rx, |mut rx| async move {
                        loop {
                            match rx.recv().await {
                                Ok(data) => {
                                    return Some((
                                        Ok::<AxumSseEvent, Infallible>(
                                            AxumSseEvent::default().data(data),
                                        ),
                                        rx,
                                    ))
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(broadcast::error::RecvError::Closed) => return None,
                            }
                        }
                    });
                    Sse::new(events)
                        .keep_alive(KeepAlive::default())
                        .into_response()
                },
            ),
        )
        .with_state(bridge.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), bridge)
}

async fn fact(harness: &TestHarness, path: &str, schema: wrath_core::SchemaName) -> Value {
    let button = schema == schemas::button();
    let event = harness
        .next_fact_matching(path, schema, WAIT)
        .await
        .unwrap_or_else(|err| panic!("no fact at {path}: {err}"));
    assert_eq!(event.provenance().origin == Origin::PhysicalControl, button, "{path}");
    event.payload
}

fn assert_unit_xy(body: &Value) {
    let x = body["color"]["xy"]["x"].as_f64().expect("x");
    let y = body["color"]["xy"]["y"].as_f64().expect("y");
    assert!(
        (0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y),
        "{body}"
    );
}

const LAMP: &str = "/hue/rooms/living-room/color-lamp";
const ROOM: &str = "/hue/rooms/living-room";
const HALL: &str = "/hue/sensors/hall-sensor";
const DIMMER: &str = "/hue/rooms/living-room/sensors/bedside-dimmer";
const SCENE: &str = "/hue/rooms/living-room/scenes/relax";

#[tokio::test]
async fn color_ct_sensors_buttons_and_scenes_end_to_end() {
    let (base_url, bridge) = start_bridge().await;
    let harness = TestHarness::new();
    let hue = HueAdapter::build(
        HueAdapterConfig::new(base_url, KEY)
            .with_sse_backoff(Duration::from_millis(20), Duration::from_millis(100)),
    )
    .unwrap();
    assert_eq!(hue.transport(), BridgeTransport::LoopbackCleartext);
    let hue_owner = hue.app().manifest().principal.clone();
    let paths = harness.bus().paths();
    let stale = Path::new("/hue/sensors/previous").unwrap();
    let id = paths
        .register_owned(stale.clone(), vec![], vec![], hue_owner.clone())
        .unwrap();
    paths.clear_claims_for_owner(&hue_owner);
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    bridge.wait_sse_connected().await;
    // The missing contact collection makes this snapshot partial.
    assert_eq!(paths.resolve(&stale), Some(id));

    // Discovery: one Thing per light, room, sensor device and scene.
    for path in [LAMP, ROOM, HALL, DIMMER, SCENE] {
        assert!(
            harness
                .bus()
                .paths()
                .resolve(&Path::new(path).unwrap())
                .is_some(),
            "{path} must be mounted"
        );
    }

    // Initial readings, on the standard schemas.
    assert_eq!(
        fact(&harness, ROOM, schemas::switch()).await,
        json!({ "on": false })
    );
    assert_eq!(
        fact(&harness, ROOM, schemas::brightness()).await,
        json!({ "level": 0.25 })
    );
    assert_eq!(
        fact(&harness, HALL, schemas::motion()).await,
        json!({ "detected": true })
    );
    assert_eq!(
        fact(&harness, HALL, schemas::temperature()).await,
        json!({ "celsius": 21.5 })
    );
    assert_eq!(
        fact(&harness, HALL, schemas::illuminance()).await,
        json!({ "lux": 100.0 })
    );
    assert_eq!(
        fact(&harness, HALL, schemas::battery()).await,
        json!({ "level": 80.0, "low": false })
    );
    assert_eq!(
        fact(&harness, DIMMER, schemas::battery()).await,
        json!({ "level": 64.0, "low": false })
    );
    assert_eq!(
        fact(&harness, SCENE, schemas::scene()).await,
        json!({ "active": false, "group":ROOM_LIVING })
    );
    let lamp_color = fact(&harness, LAMP, schemas::color()).await;
    let hue_deg = lamp_color["hue"].as_f64().unwrap();
    assert!(hue_deg > 20.0 && hue_deg < 50.0, "{lamp_color}");
    harness.drain_events();

    // RGB: color@1 on the light puts an xy inside its gamut and confirms the colour.
    let color = harness
        .request(
            LAMP,
            schemas::color(),
            json!({ "hue": 30.0, "saturation": 0.6 }),
        )
        .await
        .unwrap();
    assert!(matches!(color.kind, EventKind::Response { .. }));
    assert_eq!(color.schema, schemas::color());
    assert_eq!(color.payload, json!({ "hue": 30.0, "saturation": 0.6 }));

    // CT: color_temp@1 puts a mirek inside 153..=500.
    let ct = harness
        .request(LAMP, schemas::color_temp(), json!({ "kelvin": 2700 }))
        .await
        .unwrap();
    assert_eq!(ct.payload, json!({ "kelvin": 2703, "mireds": 370 }));

    // Switch and brightness still go to the same light.
    let on = harness
        .request(LAMP, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(on.payload, json!({ "on": true }));
    let dim = harness
        .request(LAMP, schemas::brightness(), json!({ "level": 0.5 }))
        .await
        .unwrap();
    assert_eq!(dim.payload, json!({ "level": 0.5 }));

    // The room takes colour through its grouped_light.
    let room = harness
        .request(
            ROOM,
            schemas::color(),
            json!({ "hue": 240.0, "saturation": 1.0 }),
        )
        .await
        .unwrap();
    assert_eq!(room.schema, schemas::color());

    // Scene recall.
    let recall = harness
        .request(SCENE, schemas::scene(), json!({ "active": true }))
        .await
        .unwrap();
    assert_eq!(recall.schema, schemas::scene());
    assert_eq!(
        recall.payload,
        json!({ "active": true, "group":ROOM_LIVING })
    );

    let puts = bridge.take_puts();
    assert_eq!(puts.len(), 6, "{puts:?}");
    assert_eq!(puts[0].collection, "light");
    assert_eq!(puts[0].id, LIGHT_COLOR);
    assert_unit_xy(&puts[0].body);
    assert_eq!(puts[0].body.as_object().unwrap().len(), 1, "{:?}", puts[0]);
    assert_eq!(
        puts[1],
        RecordedPut {
            collection: "light".to_string(),
            id: LIGHT_COLOR.to_string(),
            body: json!({ "color_temperature": { "mirek": 370 } }),
        }
    );
    assert_eq!(puts[2].body, json!({ "on": { "on": true } }));
    assert_eq!(puts[3].body, json!({ "on": { "on": true }, "dimming": { "brightness": 50.0 } }));
    assert_eq!(puts[4].collection, "grouped_light");
    assert_eq!(puts[4].id, GROUPED_LIVING);
    assert_unit_xy(&puts[4].body);
    assert_eq!(
        puts[5],
        RecordedPut {
            collection: "scene".to_string(),
            id: SCENE_RELAX.to_string(),
            body: json!({ "recall": { "action": "active" } }),
        }
    );

    for payload in [json!({}), json!({"action":"activate"})] {
        let response = harness.request(SCENE, schemas::scene(), payload).await.unwrap();
        assert_eq!(response.payload, json!({"active":true,"group":ROOM_LIVING}));
        assert_eq!(bridge.take_puts(), [puts[5].clone()]);
    }

    // A scene cannot be switched off, and an off-scale colour never reaches the bridge.
    let off = harness
        .request(SCENE, schemas::scene(), json!({ "active": false }))
        .await
        .unwrap();
    assert_eq!(off.schema, schemas::adapter_error());
    let err: AdapterErrorPayload = serde_json::from_value(off.payload).unwrap();
    assert_eq!(err.code, "unsupported_capability");
    assert!(bridge.take_puts().is_empty());
    // Forget the facts the confirmations above emitted, so what follows comes from SSE.
    harness.drain_events();

    // Live SSE: motion, temperature, lux, battery, a button press, a scene and a colour change.
    bridge.push(json!([{
        "id": "evt-sensors",
        "type": "update",
        "data": [
            { "id": SVC_MOTION, "type": "motion", "owner": owner(DEV_MOTION),
              "motion": { "motion": false, "motion_valid": true,
                          "motion_report": { "changed": "x", "motion": false } } },
            { "id": SVC_TEMP, "type": "temperature", "owner": owner(DEV_MOTION),
              "temperature": { "temperature": 18.25, "temperature_valid": true,
                               "temperature_report": { "changed": "x", "temperature": 18.25 } } },
            { "id": SVC_LUX, "type": "light_level", "owner": owner(DEV_MOTION),
              "light": { "light_level": 10001, "light_level_valid": true } },
            { "id": SVC_POWER_DIMMER, "type": "device_power", "owner": owner(DEV_DIMMER),
              "power_state": { "battery_state": "low", "battery_level": 5 } },
            { "id": button_id(3), "type": "button", "owner": owner(DEV_DIMMER),
              "button": { "last_event": "initial_press",
                          "button_report": { "updated": "x", "event": "initial_press" } } },
            { "id": button_id(3), "type": "button", "owner": owner(DEV_DIMMER),
              "button": { "last_event": "short_release",
                          "button_report": { "updated": "x", "event": "short_release" } } },
            { "id": SCENE_RELAX, "type": "scene", "status": { "active": "static" } },
            { "id": LIGHT_COLOR, "type": "light",
              "color": { "xy": { "x": 0.17, "y": 0.7 } } }
        ]
    }]));

    assert_eq!(
        fact(&harness, HALL, schemas::motion()).await,
        json!({ "detected": false })
    );
    assert_eq!(
        fact(&harness, HALL, schemas::temperature()).await,
        json!({ "celsius": 18.25 })
    );
    assert_eq!(
        fact(&harness, HALL, schemas::illuminance()).await,
        json!({ "lux": 10.0 })
    );
    assert_eq!(
        fact(&harness, DIMMER, schemas::battery()).await,
        json!({ "level": 5.0, "low": true })
    );
    assert_eq!(
        fact(&harness, DIMMER, schemas::button()).await,
        json!({ "action": "press", "button": 3 })
    );
    assert_eq!(
        fact(&harness, SCENE, schemas::scene()).await,
        json!({ "active": true, "group":ROOM_LIVING })
    );
    let green = fact(&harness, LAMP, schemas::color()).await;
    let green_hue = green["hue"].as_f64().unwrap();
    assert!(green_hue > 90.0 && green_hue < 150.0, "{green}");
    // The colour change was the frame's last item, so every fact the frame produced has been
    // seen: initial_press produced none of its own.
    assert!(harness
        .next_fact_matching(DIMMER, schemas::button(), Duration::from_millis(1))
        .await
        .is_err());

    // Once the remote is deleted on the bridge its buttons report nothing. The motion update
    // after it marks the point by which the press would have shown up.
    bridge.push(json!([
        { "type": "delete", "data": [{ "id": DEV_DIMMER, "type": "device" }] },
        { "type": "update", "data": [
            { "id": button_id(1), "type": "button",
              "button": { "button_report": { "updated": "x", "event": "short_release" } } },
            { "id": SVC_MOTION, "type": "motion",
              "motion": { "motion": true, "motion_valid": true } }
        ] }
    ]));
    assert_eq!(
        fact(&harness, HALL, schemas::motion()).await,
        json!({ "detected": true })
    );
    assert!(harness
        .next_fact_matching(DIMMER, schemas::button(), Duration::from_millis(1))
        .await
        .is_err());

    harness.shutdown();
}

#[tokio::test]
async fn hue_color_accepts_rgb_and_pure_orange_ff6a00() {
    let (base_url, bridge) = start_bridge().await;
    let harness = TestHarness::new();
    let hue = HueAdapter::build(
        HueAdapterConfig::new(base_url, KEY)
            .with_sse_backoff(Duration::from_millis(20), Duration::from_millis(100)),
    )
    .unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    bridge.wait_sse_connected().await;
    harness.drain_events();

    // Send #FF6A00 as sRGB channels without hue/saturation.
    let rgb_resp = harness
        .request(
            LAMP,
            schemas::color(),
            json!({ "r": 255, "g": 106, "b": 0 }),
        )
        .await
        .unwrap();
    assert!(matches!(rgb_resp.kind, EventKind::Response { .. }));
    assert_eq!(rgb_resp.schema, schemas::color());
    let rgb_hue = rgb_resp.payload["hue"].as_f64().expect("hue");
    let rgb_sat = rgb_resp.payload["saturation"].as_f64().expect("saturation");
    assert!((rgb_hue - 24.94).abs() < 0.1, "unexpected hue: {rgb_resp:?}");
    assert!((rgb_sat - 1.0).abs() < 1e-4, "unexpected sat: {rgb_resp:?}");

    // Send pure orange as hue=25, sat=1.0 while the light is off.
    let _ = harness
        .request(LAMP, schemas::switch(), json!({ "on": false }))
        .await
        .unwrap();
    let hs_resp = harness
        .request(
            LAMP,
            schemas::color(),
            json!({ "hue": 25.0, "saturation": 1.0 }),
        )
        .await
        .unwrap();
    assert!(matches!(hs_resp.kind, EventKind::Response { .. }));
    assert_eq!(hs_resp.schema, schemas::color());
    assert_eq!(hs_resp.payload, json!({ "hue": 25.0, "saturation": 1.0 }));

    // Send #FF6A00 to the room grouped_light as RGB.
    let room_resp = harness
        .request(
            ROOM,
            schemas::color(),
            json!({ "r": 255, "g": 106, "b": 0 }),
        )
        .await
        .unwrap();
    assert!(matches!(room_resp.kind, EventKind::Response { .. }));
    assert_eq!(room_resp.schema, schemas::color());

    let puts = bridge.take_puts();
    assert_eq!(puts.len(), 4, "{puts:?}");
    assert_eq!(puts[0].collection, "light");
    assert_eq!(puts[0].id, LIGHT_COLOR);
    assert_unit_xy(&puts[0].body);
    assert_eq!(puts[0].body.as_object().unwrap().len(), 1);
    let x0 = puts[0].body["color"]["xy"]["x"].as_f64().unwrap();
    let y0 = puts[0].body["color"]["xy"]["y"].as_f64().unwrap();
    assert!((x0 - 0.5684).abs() < 0.01 && (y0 - 0.3868).abs() < 0.01, "xy0=({x0}, {y0})");

    assert_eq!(puts[1].body, json!({ "on": { "on": false } }));

    assert_eq!(puts[2].collection, "light");
    assert_eq!(puts[2].id, LIGHT_COLOR);
    assert_unit_xy(&puts[2].body);
    assert_eq!(puts[2].body.as_object().unwrap().len(), 1);

    assert_eq!(puts[3].collection, "grouped_light");
    assert_eq!(puts[3].id, GROUPED_LIVING);
    assert_unit_xy(&puts[3].body);

    harness.shutdown();
}

#[test]
fn lan_bridges_must_pin_their_certificate_and_cleartext_needs_an_opt_in() {
    // An unpinned LAN bridge over https is refused at build time: its certificate chains to
    // the Hue bridge CA, which no public trust store holds, and the key must not be offered to
    // an unverified peer.
    let unpinned = HueAdapter::build(HueAdapterConfig::new("https://192.168.1.20", KEY));
    assert!(matches!(unpinned, Err(SdkError::Tls(_))));

    let pinned = HueAdapter::build(
        HueAdapterConfig::new("https://192.168.1.20", KEY)
            .with_pinned_ca_pem(TEST_BRIDGE_CA_PEM.as_bytes().to_vec()),
    )
    .expect("a pinned LAN bridge builds");
    assert_eq!(pinned.transport(), BridgeTransport::PinnedTls);

    let cleartext = HueAdapter::build(HueAdapterConfig::new("http://192.168.1.20", KEY));
    assert!(matches!(cleartext, Err(SdkError::InvalidUrl(_))));
    let opted_in = HueAdapter::build(
        HueAdapterConfig::new("http://192.168.1.20", KEY).with_allow_insecure_http(true),
    )
    .expect("cleartext builds once opted into");
    assert_eq!(opted_in.transport(), BridgeTransport::InsecureCleartext);

    // A loopback test server needs no pin and keeps full verification.
    let loopback = HueAdapter::build(HueAdapterConfig::new("https://127.0.0.1:8443", KEY))
        .expect("loopback https builds");
    assert_eq!(loopback.transport(), BridgeTransport::LoopbackTls);

    let smuggled = HueAdapter::build(
        HueAdapterConfig::new("https://192.168.1.20/api?x=1", KEY)
            .with_pinned_ca_pem(TEST_BRIDGE_CA_PEM.as_bytes().to_vec()),
    );
    assert!(matches!(smuggled, Err(SdkError::InvalidUrl(_))));
}
