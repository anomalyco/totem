//! End-to-end integration test suite for `wrath-adapter-hue`.
//!
//! Uses `wrath_adapter_sdk::TestHarness` (real hardened `wrath-core` `EventBus` + `Supervisor`)
//! paired with an in-process `axum` mock Philips Hue CLIP v2 Bridge serving
//! `/clip/v2/resource/{device,room,light}`, `PUT /clip/v2/resource/{light,grouped_light}/:id`,
//! and live `GET /eventstream/clip/v2` SSE frames.

use std::convert::Infallible;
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
use wrath_adapter_hue::{HueAdapter, HueAdapterConfig, HUE_APP_KEY_HEADER};
use wrath_adapter_sdk::schemas::{self, AdapterErrorPayload};
use wrath_adapter_sdk::TestHarness;
use wrath_core::{
    BusAction, EventKind, Path, PrincipalKind, SchemaPattern, SubscriberClass,
};

const TEST_APP_KEY: &str = "test-hue-app-key-0000";

const DEV_DESK_ID: &str = "00000000-0000-4000-8000-000000000001";
const DEV_FLOOR_ID: &str = "00000000-0000-4000-8000-000000000002";
const DEV_HALL_ID: &str = "00000000-0000-4000-8000-000000000003";
const DEV_SOLO_ID: &str = "00000000-0000-4000-8000-000000000004";

const ROOM_ALPHA_ID: &str = "00000000-0000-4000-8000-000000000101";
const ROOM_BETA_ID: &str = "00000000-0000-4000-8000-000000000102";
const GROUPED_ALPHA_ID: &str = "00000000-0000-4000-8000-000000000201";

const LIGHT_DESK_ID: &str = "00000000-0000-4000-8000-000000000301";
const LIGHT_FLOOR_ID: &str = "00000000-0000-4000-8000-000000000302";
const LIGHT_HALL_ID: &str = "00000000-0000-4000-8000-000000000303";
const LIGHT_SOLO_ID: &str = "00000000-0000-4000-8000-000000000304";
const LIGHT_ACCENT_ID: &str = "00000000-0000-4000-8000-000000000305";

#[derive(Debug, Clone, PartialEq)]
struct RecordedPut {
    resource_type: String,
    resource_id: String,
    body: Value,
}

#[derive(Clone)]
struct MockHueBridge {
    expected_key: String,
    recorded_puts: Arc<Mutex<Vec<RecordedPut>>>,
    device_put_overrides: Arc<Mutex<std::collections::BTreeMap<String, (StatusCode, Value)>>>,
    sse_tx: broadcast::Sender<String>,
    sse_connected: Arc<Notify>,
    accent_put: Arc<Notify>,
    release_put: Arc<Notify>,
}

impl MockHueBridge {
    fn new(expected_key: &str) -> Self {
        let (sse_tx, _) = broadcast::channel(64);
        Self {
            expected_key: expected_key.to_string(),
            recorded_puts: Arc::new(Mutex::new(Vec::new())),
            device_put_overrides: Arc::new(Mutex::new(std::collections::BTreeMap::new())),
            sse_tx,
            sse_connected: Arc::new(Notify::new()),
            accent_put: Arc::new(Notify::new()),
            release_put: Arc::new(Notify::new()),
        }
    }

    fn reject_device_put(&self, device_id: &str, status: StatusCode, body: Value) {
        self.device_put_overrides
            .lock()
            .insert(device_id.to_string(), (status, body));
    }

    fn verify_key(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        let key = headers
            .get(HUE_APP_KEY_HEADER)
            .and_then(|v| v.to_str().ok());
        if key == Some(self.expected_key.as_str()) {
            Ok(())
        } else {
            Err(StatusCode::FORBIDDEN)
        }
    }

    async fn wait_sse_connected(&self) {
        tokio::time::timeout(Duration::from_secs(3), self.sse_connected.notified())
            .await
            .expect("Hue adapter SSE stream did not connect within 3s");
    }

    fn push_sse(&self, payload: Value) {
        let _ = self.sse_tx.send(payload.to_string());
    }

    fn take_puts(&self) -> Vec<RecordedPut> {
        std::mem::take(&mut *self.recorded_puts.lock())
    }
}

async fn start_mock_hue_bridge() -> (String, MockHueBridge) {
    let bridge = MockHueBridge::new(TEST_APP_KEY);

    let router = Router::new()
        .route(
            "/clip/v2/resource/device",
            get(|State(st): State<MockHueBridge>, headers: HeaderMap| async move {
                if let Err(code) = st.verify_key(&headers) {
                    return code.into_response();
                }
                Json(json!({
                    "errors": [],
                    "data": [
                        {
                            "id": DEV_DESK_ID,
                            "metadata": { "name": "Desk Lamp Device" },
                            "services": [{ "rid": LIGHT_DESK_ID, "rtype": "light" }]
                        },
                        {
                            "id": DEV_FLOOR_ID,
                            "metadata": { "name": "Floor Lamp Device" },
                            "services": [{ "rid": LIGHT_FLOOR_ID, "rtype": "light" }]
                        },
                        {
                            "id": DEV_HALL_ID,
                            "metadata": { "name": "Hall Bulb Device" },
                            "services": [{ "rid": LIGHT_HALL_ID, "rtype": "light" }]
                        },
                        {
                            "id": DEV_SOLO_ID,
                            "metadata": { "name": "Standalone Lamp Device" },
                            "services": [{ "rid": LIGHT_SOLO_ID, "rtype": "light" }]
                        }
                    ]
                }))
                .into_response()
            }),
        )
        .route(
            "/clip/v2/resource/zigbee_connectivity",
            get(|| async {
                Json(json!({"errors": [], "data": [{
                    "id": "link", "type": "zigbee_connectivity",
                    "owner": {"rid": DEV_DESK_ID, "rtype": "device"},
                    "status": "connectivity_issue"
                }]}))
            }),
        )
        .route(
            "/clip/v2/resource/room",
            get(|State(st): State<MockHueBridge>, headers: HeaderMap| async move {
                if let Err(code) = st.verify_key(&headers) {
                    return code.into_response();
                }
                Json(json!({
                    "errors": [],
                    "data": [
                        {
                            "id": ROOM_ALPHA_ID,
                            "metadata": { "name": "Zone Alpha", "archetype": "other" },
                            "children": [
                                { "rid": DEV_DESK_ID, "rtype": "device" },
                                { "rid": DEV_FLOOR_ID, "rtype": "device" }
                            ],
                            "services": [
                                { "rid": GROUPED_ALPHA_ID, "rtype": "grouped_light" }
                            ]
                        },
                        {
                            "id": ROOM_BETA_ID,
                            "metadata": { "name": "Zone Beta", "archetype": "other" },
                            "children": [
                                { "rid": DEV_HALL_ID, "rtype": "device" }
                            ],
                            "services": []
                        }
                    ]
                }))
                .into_response()
            }),
        )
        .route(
            "/clip/v2/resource/light",
            get(|State(st): State<MockHueBridge>, headers: HeaderMap| async move {
                if let Err(code) = st.verify_key(&headers) {
                    return code.into_response();
                }
                Json(json!({
                    "errors": [],
                    "data": [
                        {
                            "id": LIGHT_DESK_ID,
                            "owner": { "rid": DEV_DESK_ID, "rtype": "device" },
                            "metadata": { "name": "Desk Lamp", "archetype": "table_shade" },
                            "on": { "on": true },
                            "dimming": { "brightness": 80.0, "min_dim_level": 1.0 },
                            "color_temperature": {
                                "mirek": 333,
                                "mirek_valid": true,
                                "mirek_schema": { "mirek_minimum": 153, "mirek_maximum": 500 }
                            }
                        },
                        {
                            "id": LIGHT_FLOOR_ID,
                            "owner": { "rid": DEV_FLOOR_ID, "rtype": "device" },
                            "metadata": { "name": "Floor Lamp", "archetype": "floor_shade" },
                            "on": { "on": false },
                            "dimming": { "brightness": 25.0 }
                        },
                        {
                            "id": LIGHT_HALL_ID,
                            "owner": { "rid": DEV_HALL_ID, "rtype": "device" },
                            "metadata": { "name": "Hall Bulb", "archetype": "classic_bulb" },
                            "on": { "on": true },
                            "dimming": { "brightness": 50.0 }
                        },
                        {
                            "id": LIGHT_SOLO_ID,
                            "owner": { "rid": DEV_SOLO_ID, "rtype": "device" },
                            "metadata": { "name": "Standalone Lamp", "archetype": "classic_bulb" },
                            "on": { "on": false }
                        }
                    ]
                }))
                .into_response()
            }),
        )
        .route(
            "/clip/v2/resource/light/{id}",
            put(
                |State(st): State<MockHueBridge>,
                 headers: HeaderMap,
                 AxumPath(id): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    if let Err(code) = st.verify_key(&headers) {
                        return code.into_response();
                    }
                    st.recorded_puts.lock().push(RecordedPut {
                        resource_type: "light".to_string(),
                        resource_id: id.clone(),
                        body,
                    });
                    if let Some((status, body)) = st.device_put_overrides.lock().get(&id).cloned() {
                        return (status, Json(body)).into_response();
                    }
                    if id == LIGHT_ACCENT_ID {
                        st.accent_put.notify_one();
                        tokio::time::timeout(Duration::from_secs(2), st.release_put.notified())
                            .await
                            .expect("the delete must be processed while the PUT is in flight");
                    }
                    Json(json!({
                        "errors": [],
                        "data": [{ "rid": id, "rtype": "light" }]
                    }))
                    .into_response()
                },
            ),
        )
        .route(
            "/clip/v2/resource/device/{id}",
            put(
                |State(st): State<MockHueBridge>,
                 headers: HeaderMap,
                 AxumPath(id): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    if let Err(code) = st.verify_key(&headers) {
                        return code.into_response();
                    }
                    st.recorded_puts.lock().push(RecordedPut {
                        resource_type: "device".to_string(),
                        resource_id: id.clone(),
                        body,
                    });
                    if let Some((status, err_body)) = st.device_put_overrides.lock().get(&id).cloned() {
                        return (status, Json(err_body)).into_response();
                    }
                    Json(json!({
                        "errors": [],
                        "data": [{ "rid": id, "rtype": "device" }]
                    }))
                    .into_response()
                },
            ),
        )
        .route(
            "/clip/v2/resource/grouped_light/{id}",
            put(
                |State(st): State<MockHueBridge>,
                 headers: HeaderMap,
                 AxumPath(id): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    if let Err(code) = st.verify_key(&headers) {
                        return code.into_response();
                    }
                    st.recorded_puts.lock().push(RecordedPut {
                        resource_type: "grouped_light".to_string(),
                        resource_id: id.clone(),
                        body,
                    });
                    Json(json!({
                        "errors": [],
                        "data": [{ "rid": id, "rtype": "grouped_light" }]
                    }))
                    .into_response()
                },
            ),
        )
        .route(
            "/eventstream/clip/v2",
            get(|State(st): State<MockHueBridge>, headers: HeaderMap| async move {
                if let Err(code) = st.verify_key(&headers) {
                    return code.into_response();
                }
                let rx = st.sse_tx.subscribe();
                st.sse_connected.notify_one();

                let stream = stream::unfold(rx, |mut rx| async move {
                    loop {
                        match rx.recv().await {
                            Ok(data) => {
                                return Some((
                                    Ok::<AxumSseEvent, Infallible>(
                                        AxumSseEvent::default().event("message").data(data),
                                    ),
                                    rx,
                                ));
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                });
                Sse::new(stream)
                    .keep_alive(KeepAlive::default())
                    .into_response()
            }),
        )
        .with_state(bridge.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (format!("http://{addr}"), bridge)
}

#[tokio::test]
async fn hue_discovery_mounts_nested_rooms_and_lights_with_stable_thing_ids() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    let harness = TestHarness::new();

    let hue = HueAdapter::build(
        HueAdapterConfig::new(base_url, TEST_APP_KEY)
            .with_sse_backoff(Duration::from_millis(20), Duration::from_millis(100)),
    )
    .unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    bridge.wait_sse_connected().await;

    // Verify nested room & light Things mounted cleanly.
    let paths = harness.bus().paths();
    let room_alpha_id = paths
        .resolve(&Path::new("/hue/rooms/zone-alpha").unwrap())
        .expect("room zone-alpha mounted");
    let room_beta_id = paths
        .resolve(&Path::new("/hue/rooms/zone-beta").unwrap())
        .expect("room zone-beta mounted");
    let desk_id = paths
        .resolve(&Path::new("/hue/rooms/zone-alpha/desk-lamp").unwrap())
        .expect("desk-lamp nested under zone-alpha");
    let floor_id = paths
        .resolve(&Path::new("/hue/rooms/zone-alpha/floor-lamp").unwrap())
        .expect("floor-lamp nested under zone-alpha");
    let hall_id = paths
        .resolve(&Path::new("/hue/rooms/zone-beta/hall-bulb").unwrap())
        .expect("hall-bulb nested under zone-beta");
    let solo_id = paths
        .resolve(&Path::new("/hue/lights/standalone-lamp").unwrap())
        .expect("unassigned light mounted under /hue/lights");

    // Verify distinct immutable ThingIds and accurate per-bulb capabilities.
    assert_ne!(room_alpha_id, room_beta_id);
    assert_ne!(desk_id, floor_id);
    assert_ne!(hall_id, solo_id);

    let desk_rec = paths.get(desk_id).unwrap();
    assert!(desk_rec.schemas_emitted.contains(&schemas::switch()));
    assert!(desk_rec.schemas_emitted.contains(&schemas::brightness()));
    assert!(desk_rec.schemas_emitted.contains(&schemas::color_temp()));

    let floor_rec = paths.get(floor_id).unwrap();
    assert!(floor_rec.schemas_emitted.contains(&schemas::switch()));
    assert!(floor_rec.schemas_emitted.contains(&schemas::brightness()));
    assert!(!floor_rec.schemas_emitted.contains(&schemas::color_temp()));

    let solo_rec = paths.get(solo_id).unwrap();
    assert_eq!(
        solo_rec.schemas_emitted,
        vec![schemas::switch(), wrath_adapter_sdk::names::name(), schemas::availability()]
    );

    // Verify initial discovery Facts arrived on the bus.
    let init_sw = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(init_sw.thing_id, desk_id);
    assert_eq!(init_sw.payload, json!({ "on": true }));

    let init_br = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(init_br.thing_id, desk_id);
    assert_eq!(init_br.payload, json!({ "level": 0.8 }));

    let init_ct = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::color_temp(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(init_ct.thing_id, desk_id);
    assert_eq!(init_ct.payload, json!({ "kelvin": 3003, "mireds": 333 }));

    // A duplicate SSE `add` for an already mounted light preserves its exact ThingId.
    bridge.push_sse(json!([
        {
            "id": "ev-dup-add",
            "type": "add",
            "data": [{
                "id": LIGHT_DESK_ID,
                "type": "light",
                "owner": { "rid": DEV_DESK_ID, "rtype": "device" },
                "metadata": { "name": "Desk Lamp" },
                "on": { "on": false }
            }]
        }
    ]));
    let dup_ev = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(dup_ev.thing_id, desk_id);
    assert_eq!(dup_ev.payload, json!({ "on": false }));
    assert_eq!(
        paths.resolve(&Path::new("/hue/rooms/zone-alpha/desk-lamp").unwrap()),
        Some(desk_id)
    );

    harness.shutdown();
}

#[tokio::test]
async fn hue_live_sse_push_emits_normalized_facts_and_handles_add_and_delete() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    let harness = TestHarness::new();

    let hue = HueAdapter::build(
        HueAdapterConfig::new(base_url, TEST_APP_KEY)
            .with_sse_backoff(Duration::from_millis(20), Duration::from_millis(100)),
    )
    .unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    bridge.wait_sse_connected().await;
    harness.drain_events();

    let desk_id = harness
        .bus()
        .paths()
        .resolve(&Path::new("/hue/rooms/zone-alpha/desk-lamp").unwrap())
        .unwrap();

    // 1. Live CLIP v2 SSE `update` frame on a light immediately emits normalized Wrath Facts.
    bridge.push_sse(json!([
        {
            "id": "ev-update-1",
            "type": "update",
            "data": [{
                "id": LIGHT_DESK_ID,
                "type": "light",
                "on": { "on": true },
                "dimming": { "brightness": 42.5 },
                "color_temperature": { "mirek": 250, "mirek_valid": true }
            }]
        }
    ]));

    let sw = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(sw.thing_id, desk_id);
    assert_eq!(sw.payload, json!({ "on": true }));

    let br = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(br.thing_id, desk_id);
    assert_eq!(br.payload, json!({ "level": 0.425 }));

    let ct = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::color_temp(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(ct.thing_id, desk_id);
    assert_eq!(ct.payload, json!({ "kelvin": 4000, "mireds": 250 }));

    // 2. Live SSE `grouped_light` update emits normalized Fact on the parent Room Thing.
    bridge.push_sse(json!([
        {
            "id": "ev-group-1",
            "type": "update",
            "data": [{
                "id": GROUPED_ALPHA_ID,
                "type": "grouped_light",
                "on": { "on": false },
                "dimming": { "brightness": 10.0 }
            }]
        }
    ]));
    let room_sw = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(room_sw.payload, json!({ "on": false }));
    let room_br = harness
        .next_fact_matching(
            "/hue/rooms/zone-alpha",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(room_br.payload, json!({ "level": 0.1 }));

    // 3. Live SSE `add` mounts a new light dynamically under Zone Beta, and `delete` deactivates it.
    bridge.push_sse(json!([
        {
            "id": "ev-add-1",
            "type": "add",
            "data": [{
                "id": LIGHT_ACCENT_ID,
                "type": "light",
                "owner": { "rid": DEV_HALL_ID, "rtype": "device" },
                "metadata": { "name": "Accent Lamp" },
                "on": { "on": true },
                "dimming": { "brightness": 60.0 }
            }]
        }
    ]));
    let added_br = harness
        .next_fact_matching(
            "/hue/rooms/zone-beta/accent-lamp",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(added_br.payload, json!({ "level": 0.6 }));

    // The bridge holds the PUT open until the Fact following the deletion arrives.
    let accent = "/hue/rooms/zone-beta/accent-lamp";
    let (response, ()) = tokio::join!(
        harness.request(accent, schemas::switch(), json!({ "on": false })),
        async {
            tokio::time::timeout(Duration::from_secs(2), bridge.accent_put.notified())
                .await
                .unwrap();
            bridge.push_sse(json!([
                {
                    "id": "ev-del-1", "type": "delete",
                    "data": [{ "id": LIGHT_ACCENT_ID, "type": "light" }]
                },
                {
                    "id": "ev-update-2", "type": "update",
                    "data": [{ "id": LIGHT_DESK_ID, "type": "light", "on": { "on": false } }]
                }
            ]));
            let marker = harness
                .next_fact_matching(
                    "/hue/rooms/zone-alpha/desk-lamp",
                    schemas::switch(),
                    Duration::from_secs(1),
                )
                .await
                .unwrap();
            assert_eq!(marker.payload, json!({ "on": false }));
            bridge.release_put.notify_one();
        }
    );
    assert_eq!(response.unwrap().payload, json!({ "on": false }));
    let resp = harness
        .request(accent, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(resp.schema, schemas::adapter_error());
    let err: AdapterErrorPayload = serde_json::from_value(resp.payload).unwrap();
    assert_eq!(err.code, "resource_not_found");
    assert_eq!(bridge.take_puts().len(), 1);

    harness.shutdown();
}

#[tokio::test]
async fn hue_outbound_requests_send_exact_clip_v2_puts_and_return_correlated_responses() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    let harness = TestHarness::new();

    let hue = HueAdapter::build(HueAdapterConfig::new(base_url, TEST_APP_KEY)).unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    harness.drain_events();

    // 1. switch@1 Request -> exact PUT /clip/v2/resource/light/<id> { "on": { "on": false } }
    let sw_resp = harness
        .request(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .unwrap();
    assert!(matches!(sw_resp.kind, EventKind::Response { .. }));
    assert_eq!(sw_resp.schema, schemas::switch());
    assert_eq!(sw_resp.payload, json!({ "on": false }));
    assert!(sw_resp.causality.caused_by.is_some());

    // 2. Brightness also turns the light back on.
    let br_resp = harness
        .request(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::brightness(),
            json!({ "level": 0.65 }),
        )
        .await
        .unwrap();
    assert!(matches!(br_resp.kind, EventKind::Response { .. }));
    assert_eq!(br_resp.schema, schemas::brightness());
    assert_eq!(br_resp.payload, json!({ "level": 0.65 }));

    // 3. color_temp@1 Request -> exact PUT { "color_temperature": { "mirek": 250 } } (4000K)
    let ct_resp = harness
        .request(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::color_temp(),
            json!({ "kelvin": 4000 }),
        )
        .await
        .unwrap();
    assert!(matches!(ct_resp.kind, EventKind::Response { .. }));
    assert_eq!(ct_resp.schema, schemas::color_temp());
    assert_eq!(ct_resp.payload, json!({ "kelvin": 4000, "mireds": 250 }));

    // 4. Room Thing with grouped_light -> PUT /clip/v2/resource/grouped_light/<id>
    let room_resp = harness
        .request(
            "/hue/rooms/zone-alpha",
            schemas::brightness(),
            json!({ "level": 0.4 }),
        )
        .await
        .unwrap();
    assert!(matches!(room_resp.kind, EventKind::Response { .. }));
    assert_eq!(room_resp.payload, json!({ "level": 0.4 }));

    // 5. Room Thing without grouped_light fans out PUT /clip/v2/resource/light/<member>
    let beta_resp = harness
        .request(
            "/hue/rooms/zone-beta",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .unwrap();
    assert!(matches!(beta_resp.kind, EventKind::Response { .. }));
    assert_eq!(beta_resp.payload, json!({ "on": false }));

    let puts = bridge.take_puts();
    assert_eq!(
        puts,
        vec![
            RecordedPut {
                resource_type: "light".to_string(),
                resource_id: LIGHT_DESK_ID.to_string(),
                body: json!({ "on": { "on": false } }),
            },
            RecordedPut {
                resource_type: "light".to_string(),
                resource_id: LIGHT_DESK_ID.to_string(),
                body: json!({ "on": { "on": true }, "dimming": { "brightness": 65.0 } }),
            },
            RecordedPut {
                resource_type: "light".to_string(),
                resource_id: LIGHT_DESK_ID.to_string(),
                body: json!({ "color_temperature": { "mirek": 250 } }),
            },
            RecordedPut {
                resource_type: "grouped_light".to_string(),
                resource_id: GROUPED_ALPHA_ID.to_string(),
                body: json!({ "on": { "on": true }, "dimming": { "brightness": 40.0 } }),
            },
            RecordedPut {
                resource_type: "light".to_string(),
                resource_id: LIGHT_HALL_ID.to_string(),
                body: json!({ "on": { "on": false } }),
            },
        ]
    );

    // 6. color_temp@1 on dimmable-only bulb returns clean adapter.error@1 without hitting bridge.
    let err_resp = harness
        .request(
            "/hue/rooms/zone-alpha/floor-lamp",
            schemas::color_temp(),
            json!({ "kelvin": 3000 }),
        )
        .await
        .unwrap();
    assert!(matches!(err_resp.kind, EventKind::Response { .. }));
    assert_eq!(err_resp.schema, schemas::adapter_error());
    let err_payload: AdapterErrorPayload = serde_json::from_value(err_resp.payload).unwrap();
    assert!(!err_payload.ok);
    assert_eq!(err_payload.code, "unsupported_capability");
    assert!(bridge.take_puts().is_empty());

    harness.shutdown();
}

#[tokio::test]
async fn hue_unauthorized_principal_is_rejected_by_wrath_core_grants() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    let harness = TestHarness::new();

    let hue = HueAdapter::build(HueAdapterConfig::new(base_url, TEST_APP_KEY)).unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();

    // Unauthorized principal has ZERO grants -> denied by wrath-core before reaching the adapter.
    let stranger = harness
        .register_principal(
            "/principals/untrusted-client",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .unwrap();

    harness
        .assert_request_denied(
            &stranger,
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await;
    harness
        .assert_request_denied(
            &stranger,
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await;
    harness
        .assert_request_denied(
            &stranger,
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::color_temp(),
            json!({ "kelvin": 3000 }),
        )
        .await;

    // Confirm zero outbound HTTP PUT calls leaked to the mock Hue bridge!
    assert!(bridge.take_puts().is_empty());

    // Also verify an LlmAgent with an Ask grant suspends until human approval and marks provenance.
    let agent = harness
        .register_principal(
            "/principals/lighting-agent",
            PrincipalKind::LlmAgent,
            SubscriberClass::Agent,
        )
        .unwrap();
    harness
        .ask(
            &agent,
            BusAction::Request,
            "/hue/**",
            SchemaPattern::Exact(schemas::brightness()),
        )
        .unwrap();
    harness
        .allow(
            &agent,
            BusAction::Receive,
            "/hue/**",
            SchemaPattern::Exact(schemas::brightness()),
        )
        .unwrap();

    let pending = harness
        .assert_ask_required(
            &agent,
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::brightness(),
            json!({ "level": 0.25 }),
        )
        .await;
    assert!(bridge.take_puts().is_empty());

    let approved = pending.approve().await.unwrap();
    assert!(matches!(approved.kind, EventKind::Response { .. }));
    assert_eq!(approved.payload, json!({ "level": 0.25 }));
    assert!(approved.provenance().llm_derived);
    assert_eq!(
        bridge.take_puts(),
        vec![RecordedPut {
            resource_type: "light".to_string(),
            resource_id: LIGHT_DESK_ID.to_string(),
            body: json!({ "on": { "on": true }, "dimming": { "brightness": 25.0 } }),
        }]
    );

    harness.shutdown();
}

#[tokio::test]
async fn hue_identify_targets_owner_device_falls_back_to_light_alert_and_rejects_invalid_duration() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    let harness = TestHarness::new();

    let hue = HueAdapter::build(
        HueAdapterConfig::new(base_url, TEST_APP_KEY)
            .with_sse_backoff(Duration::from_millis(20), Duration::from_millis(100)),
    )
    .unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    bridge.wait_sse_connected().await;
    harness.drain_events();

    // Light mounted with an owner device RID accepts identify.request@1 and does not emit it.
    let paths = harness.bus().paths();
    let desk_id = paths
        .resolve(&Path::new("/hue/rooms/zone-alpha/desk-lamp").unwrap())
        .expect("desk-lamp mounted");
    let desk_rec = paths.get(desk_id).unwrap();
    assert!(
        desk_rec.schemas_accepted.contains(&schemas::identify_request()),
        "Hue light must accept identify.request@1"
    );
    assert!(
        !desk_rec.schemas_emitted.contains(&schemas::identify_request()),
        "identify.request@1 is a request schema, not an emitted state fact"
    );

    // Add an ownerless light via SSE to exercise the light alert.breathe fallback.
    let orphan_light_id = "00000000-0000-4000-8000-000000000399";
    bridge.push_sse(json!([
        {
            "id": "ev-add-orphan",
            "type": "add",
            "data": [{
                "id": orphan_light_id,
                "type": "light",
                "metadata": { "name": "Orphan Lamp" },
                "on": { "on": true }
            }]
        }
    ]));
    let _ = harness
        .next_fact_matching(
            "/hue/lights/orphan-lamp",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

    // 1. Light with known owner device RID -> PUT /clip/v2/resource/device/<owner_rid> {"identify":{"action":"identify"}}
    let resp = harness
        .request(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::identify_request(),
            json!({ "duration_s": 15 }),
        )
        .await
        .unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.schema, schemas::identify_request());
    assert_eq!(resp.payload, json!({ "duration_s": 15 }));

    // 2. Default duration when omitted -> 10s
    let default_resp = harness
        .request(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::identify_request(),
            json!({}),
        )
        .await
        .unwrap();
    assert!(matches!(default_resp.kind, EventKind::Response { .. }));
    assert_eq!(default_resp.schema, schemas::identify_request());
    assert_eq!(default_resp.payload, json!({ "duration_s": 10 }));

    // 3. Light without owner device RID -> fallback PUT /clip/v2/resource/light/<light_rid> {"alert":{"action":"breathe"}}
    let fallback_resp = harness
        .request(
            "/hue/lights/orphan-lamp",
            schemas::identify_request(),
            json!({ "duration_s": 5 }),
        )
        .await
        .unwrap();
    assert!(matches!(fallback_resp.kind, EventKind::Response { .. }));
    assert_eq!(fallback_resp.schema, schemas::identify_request());
    assert_eq!(fallback_resp.payload, json!({ "duration_s": 5 }));

    assert_eq!(
        bridge.take_puts(),
        vec![
            RecordedPut {
                resource_type: "device".to_string(),
                resource_id: DEV_DESK_ID.to_string(),
                body: json!({ "identify": { "action": "identify" } }),
            },
            RecordedPut {
                resource_type: "device".to_string(),
                resource_id: DEV_DESK_ID.to_string(),
                body: json!({ "identify": { "action": "identify" } }),
            },
            RecordedPut {
                resource_type: "light".to_string(),
                resource_id: orphan_light_id.to_string(),
                body: json!({ "alert": { "action": "breathe" } }),
            },
        ]
    );

    // 4. Invalid durations are rejected with adapter.error@1 without hitting the bridge.
    for bad in [
        json!({ "duration_s": 0 }),
        json!({ "duration_s": 61 }),
        json!({ "duration_s": -1 }),
        json!({ "duration_s": "10" }),
        json!({ "duration_s": 5.5 }),
    ] {
        let err_resp = harness
            .request(
                "/hue/rooms/zone-alpha/desk-lamp",
                schemas::identify_request(),
                bad.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            err_resp.schema,
            schemas::adapter_error(),
            "expected error for {bad}"
        );
        let err_payload: AdapterErrorPayload = serde_json::from_value(err_resp.payload).unwrap();
        assert!(!err_payload.ok);
    }
    assert!(bridge.take_puts().is_empty());

    // 5. Room does not support identify.request@1.
    let room_err = harness
        .request(
            "/hue/rooms/zone-alpha",
            schemas::identify_request(),
            json!({ "duration_s": 10 }),
        )
        .await
        .unwrap();
    assert_eq!(room_err.schema, schemas::adapter_error());
    assert!(bridge.take_puts().is_empty());

    harness.shutdown();
}

#[tokio::test]
async fn hue_identify_falls_back_to_light_alert_when_bridge_rejects_device_identify() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    // Simulate a third-party Zigbee bulb with an owner device RID whose bridge rejects
    // PUT /clip/v2/resource/device/{id} with HTTP 400, plus one returning a CLIP error body.
    bridge.reject_device_put(
        DEV_DESK_ID,
        StatusCode::BAD_REQUEST,
        json!({
            "errors": [{ "description": "device does not support identify" }],
            "data": []
        }),
    );
    bridge.reject_device_put(
        DEV_FLOOR_ID,
        StatusCode::MULTI_STATUS,
        json!({
            "errors": [{ "description": "identify action unsupported for third-party device" }],
            "data": []
        }),
    );

    let harness = TestHarness::new();
    let hue = HueAdapter::build(
        HueAdapterConfig::new(base_url, TEST_APP_KEY)
            .with_sse_backoff(Duration::from_millis(20), Duration::from_millis(100)),
    )
    .unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    bridge.wait_sse_connected().await;
    harness.drain_events();

    // Case 1: Bridge returns HTTP 400 on device/{id} -> retries light/{id} alert.breathe.
    let resp_400 = harness
        .request(
            "/hue/rooms/zone-alpha/desk-lamp",
            schemas::identify_request(),
            json!({ "duration_s": 10 }),
        )
        .await
        .unwrap();
    assert!(
        matches!(resp_400.kind, EventKind::Response { .. }),
        "expected response, got {resp_400:?}"
    );
    assert_eq!(resp_400.schema, schemas::identify_request());
    assert_eq!(resp_400.payload, json!({ "duration_s": 10 }));

    // Case 2: Bridge returns HTTP 207 with CLIP errors on device/{id} -> retries light/{id} alert.breathe.
    let resp_clip = harness
        .request(
            "/hue/rooms/zone-alpha/floor-lamp",
            schemas::identify_request(),
            json!({ "duration_s": 10 }),
        )
        .await
        .unwrap();
    assert!(
        matches!(resp_clip.kind, EventKind::Response { .. }),
        "expected response, got {resp_clip:?}"
    );
    assert_eq!(resp_clip.schema, schemas::identify_request());
    assert_eq!(resp_clip.payload, json!({ "duration_s": 10 }));

    assert_eq!(
        bridge.take_puts(),
        vec![
            RecordedPut {
                resource_type: "device".to_string(),
                resource_id: DEV_DESK_ID.to_string(),
                body: json!({ "identify": { "action": "identify" } }),
            },
            RecordedPut {
                resource_type: "light".to_string(),
                resource_id: LIGHT_DESK_ID.to_string(),
                body: json!({ "alert": { "action": "breathe" } }),
            },
            RecordedPut {
                resource_type: "device".to_string(),
                resource_id: DEV_FLOOR_ID.to_string(),
                body: json!({ "identify": { "action": "identify" } }),
            },
            RecordedPut {
                resource_type: "light".to_string(),
                resource_id: LIGHT_FLOOR_ID.to_string(),
                body: json!({ "alert": { "action": "breathe" } }),
            },
        ]
    );

    harness.shutdown();
}

#[tokio::test]
async fn zigbee_connectivity_reaches_the_light_at_discovery_and_on_ownerless_updates() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    let harness = TestHarness::new();
    let hue = HueAdapter::build(HueAdapterConfig::new(base_url, TEST_APP_KEY)).unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    bridge.wait_sse_connected().await;

    let path = "/hue/rooms/zone-alpha/desk-lamp";
    for (status, expected) in [(None, "down"), (Some("connected"), "up"), (Some("disconnected"), "down")] {
        if let Some(status) = status {
            bridge.push_sse(json!([{"type":"update","data":[{
                "id":"link", "type":"zigbee_connectivity", "status":status
            }]}]));
        }
        let event = harness.next_fact_matching(path, schemas::availability(), Duration::from_secs(2))
            .await.unwrap();
        assert_eq!(event.payload, json!({"status":expected}));
    }
    harness.shutdown();
}

#[tokio::test]
async fn communication_issues_allow_acknowledged_off_but_give_advice_for_on() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    let harness = TestHarness::new();
    let hue = HueAdapter::build(HueAdapterConfig::new(base_url, TEST_APP_KEY)).unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    bridge.reject_device_put(LIGHT_DESK_ID, StatusCode::OK, json!({
        "data":[{"rid": LIGHT_DESK_ID, "rtype": "light"}],
        "errors":[{"description":format!(
            "device (light) {LIGHT_DESK_ID} has communication issues, command (.on.on) may not have effect"
        )}]
    }));
    let path = "/hue/rooms/zone-alpha/desk-lamp";
    let off = harness.request(path, schemas::switch(), json!({"on":false})).await.unwrap();
    assert_eq!(off.schema, schemas::switch());
    assert_eq!(off.payload, json!({"on":false}));
    let reply = harness.request(path, schemas::switch(), json!({"on":true}))
        .await.unwrap();
    assert_eq!(reply.schema, schemas::adapter_error());
    assert_eq!(reply.payload["message"],
        "This light is not answering the Hue bridge. Check that its wall switch is on.");
    harness.shutdown();
}

#[tokio::test]
async fn brightness_turns_an_off_room_on_and_zero_turns_it_off() {
    let (base_url, bridge) = start_mock_hue_bridge().await;
    let harness = TestHarness::new();
    let hue = HueAdapter::build(HueAdapterConfig::new(base_url, TEST_APP_KEY)).unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();
    let room = "/hue/rooms/zone-alpha";
    harness.request(room, schemas::switch(), json!({"on":false})).await.unwrap();
    for level in [0.1, 0.0] {
        let reply = harness.request(room, schemas::brightness(), json!({"level":level})).await.unwrap();
        assert_eq!(reply.payload["level"], level);
    }
    let puts = bridge.take_puts();
    assert!(puts.iter().all(|put| put.resource_id == GROUPED_ALPHA_ID));
    assert_eq!(puts[0].body, json!({"on":{"on":false}}));
    assert_eq!(puts[1].body, json!({"on":{"on":true},"dimming":{"brightness":10.0}}));
    assert_eq!(puts[2].body["on"]["on"], false);
    harness.shutdown();
}
