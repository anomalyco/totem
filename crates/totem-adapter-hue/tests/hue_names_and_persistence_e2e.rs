//! End-to-end tests for Hue UTF-8 `name@1` publishing and persistent `rid -> path` allocations.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as AxumSseEvent, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use futures_util::stream;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use totem_adapter_hue::{HueAdapter, HueAdapterConfig, HUE_APP_KEY_HEADER};
use totem_adapter_sdk::{names, TestHarness};
use totem_core::{Adapter, Path};

const APP_KEY: &str = "test-hue-unicode-key";

const DEV_CAFE_LIGHT: &str = "20000000-0000-4000-8000-000000000001";
const DEV_ASA_SENSOR: &str = "20000000-0000-4000-8000-000000000002";
const ROOM_KOK: &str = "20000000-0000-4000-8000-000000000101";
const GROUPED_KOK: &str = "20000000-0000-4000-8000-000000000201";
const LIGHT_CAFE: &str = "20000000-0000-4000-8000-000000000301";
const SVC_MOTION_ASA: &str = "20000000-0000-4000-8000-000000000401";
const SCENE_KVALL: &str = "20000000-0000-4000-8000-000000000501";

#[derive(Clone)]
struct DynamicBridge {
    collections: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl DynamicBridge {
    fn new(collections: BTreeMap<String, Value>) -> Self {
        Self {
            collections: Arc::new(Mutex::new(collections)),
        }
    }

    fn authorised(headers: &HeaderMap) -> bool {
        headers
            .get(HUE_APP_KEY_HEADER)
            .and_then(|v| v.to_str().ok())
            == Some(APP_KEY)
    }
}

async fn start_dynamic_bridge(collections: BTreeMap<String, Value>) -> (String, DynamicBridge) {
    let bridge = DynamicBridge::new(collections);
    let router = Router::new()
        .route(
            "/clip/v2/resource/{collection}",
            get(
                |State(st): State<DynamicBridge>,
                 headers: HeaderMap,
                 AxumPath(collection): AxumPath<String>| async move {
                    if !DynamicBridge::authorised(&headers) {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    let data = st.collections.lock().get(&collection).cloned();
                    match data {
                        Some(data) => Json(json!({ "errors": [], "data": data })).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .route(
            "/eventstream/clip/v2",
            get(|headers: HeaderMap| async move {
                if !DynamicBridge::authorised(&headers) {
                    return StatusCode::FORBIDDEN.into_response();
                }
                let pending = stream::pending::<Result<AxumSseEvent, Infallible>>();
                Sse::new(pending)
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
async fn hue_publishes_utf8_name_facts_for_rooms_lights_sensors_and_scenes() {
    let mut map = BTreeMap::new();
    map.insert(
        "device".to_string(),
        json!([
            {
                "id": DEV_CAFE_LIGHT,
                "metadata": { "name": "Café Lamp Device" },
                "services": [{ "rid": LIGHT_CAFE, "rtype": "light" }]
            },
            {
                "id": DEV_ASA_SENSOR,
                "metadata": { "name": "Åsa Motion" },
                "services": [{ "rid": SVC_MOTION_ASA, "rtype": "motion" }]
            }
        ]),
    );
    map.insert(
        "room".to_string(),
        json!([
            {
                "id": ROOM_KOK,
                "metadata": { "name": "Kök", "archetype": "kitchen" },
                "children": [{ "rid": DEV_CAFE_LIGHT, "rtype": "device" }],
                "services": [{ "rid": GROUPED_KOK, "rtype": "grouped_light" }]
            }
        ]),
    );
    map.insert(
        "light".to_string(),
        json!([
            {
                "id": LIGHT_CAFE,
                "type": "light",
                "owner": { "rid": DEV_CAFE_LIGHT, "rtype": "device" },
                "metadata": { "name": "Café Lamp", "archetype": "table_shade" },
                "on": { "on": true },
                "dimming": { "brightness": 60.0 }
            }
        ]),
    );
    map.insert(
        "motion".to_string(),
        json!([
            {
                "id": SVC_MOTION_ASA,
                "type": "motion",
                "owner": { "rid": DEV_ASA_SENSOR, "rtype": "device" },
                "motion": { "motion": false, "motion_valid": true }
            }
        ]),
    );
    map.insert(
        "scene".to_string(),
        json!([
            {
                "id": SCENE_KVALL,
                "type": "scene",
                "metadata": { "name": "Kväll" },
                "group": { "rid": ROOM_KOK, "rtype": "room" },
                "status": { "active": "inactive" }
            }
        ]),
    );

    let (base_url, _bridge) = start_dynamic_bridge(map).await;
    let harness = TestHarness::new();

    let hue = HueAdapter::build(HueAdapterConfig::new(base_url, APP_KEY)).unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();

    assert!(harness.bus().paths().resolve(&Path::new("/hue/rooms/k-k").unwrap()).is_some());
    assert!(harness.bus().paths().resolve(&Path::new("/hue/rooms/k-k/caf-lamp").unwrap()).is_some());
    assert!(harness.bus().paths().resolve(&Path::new("/hue/sensors/sa-motion").unwrap()).is_some());
    assert!(harness.bus().paths().resolve(&Path::new("/hue/rooms/k-k/scenes/kv-ll").unwrap()).is_some());

    let room_name = harness
        .next_fact_matching("/hue/rooms/k-k", names::name(), Duration::from_millis(200))
        .await
        .expect("room must publish exact UTF-8 name@1");
    assert_eq!(room_name.payload, json!({ "name": "Kök" }));

    let light_name = harness
        .next_fact_matching("/hue/rooms/k-k/caf-lamp", names::name(), Duration::from_millis(200))
        .await
        .expect("light must publish exact UTF-8 name@1");
    assert_eq!(light_name.payload, json!({ "name": "Café Lamp" }));

    let sensor_name = harness
        .next_fact_matching("/hue/sensors/sa-motion", names::name(), Duration::from_millis(200))
        .await
        .expect("sensor must publish exact UTF-8 name@1");
    assert_eq!(sensor_name.payload, json!({ "name": "Åsa Motion" }));

    let scene_name = harness
        .next_fact_matching("/hue/rooms/k-k/scenes/kv-ll", names::name(), Duration::from_millis(200))
        .await
        .expect("scene must publish exact UTF-8 name@1");
    assert_eq!(scene_name.payload, json!({ "name": "Kväll" }));

    harness.shutdown();
}

#[tokio::test]
async fn hue_persists_rid_to_path_allocations_across_restart_and_rename() {
    const DEV_KITCHEN: &str = "30000000-0000-4000-8000-000000000001";
    const LIGHT_KITCHEN: &str = "30000000-0000-4000-8000-000000000301";
    const DEV_NEW: &str = "30000000-0000-4000-8000-000000000002";
    const LIGHT_NEW: &str = "30000000-0000-4000-8000-000000000302";

    let state_dir = std::env::temp_dir().join(format!(
        "totem-hue-persist-test-{}",
        totem_core::ThingId::mint().id
    ));
    std::fs::create_dir_all(&state_dir).unwrap();

    let mut initial = BTreeMap::new();
    initial.insert(
        "device".to_string(),
        json!([{
            "id": DEV_KITCHEN,
            "metadata": { "name": "Kitchen Lamp Device" },
            "services": [{ "rid": LIGHT_KITCHEN, "rtype": "light" }]
        }]),
    );
    initial.insert("room".to_string(), json!([]));
    initial.insert(
        "light".to_string(),
        json!([{
            "id": LIGHT_KITCHEN,
            "type": "light",
            "owner": { "rid": DEV_KITCHEN, "rtype": "device" },
            "metadata": { "name": "Kitchen Lamp" },
            "on": { "on": true },
            "dimming": { "brightness": 75.0 }
        }]),
    );

    let (base_url, bridge) = start_dynamic_bridge(initial).await;
    let harness = TestHarness::new();

    // First run: discover "Kitchen Lamp", capture its path & ThingId, verify name@1.
    let first = HueAdapter::build(
        HueAdapterConfig::new(base_url.clone(), APP_KEY).with_state_dir(state_dir.clone()),
    )
    .unwrap();
    let principal = first.app().manifest().principal.clone();
    harness.mount_app(first.app()).await.unwrap();
    first.wait_discovered().await.unwrap();

    let kitchen_path = Path::new("/hue/lights/kitchen-lamp").unwrap();
    let original_thing_id = harness
        .bus()
        .paths()
        .resolve(&kitchen_path)
        .expect("initial light must mount at /hue/lights/kitchen-lamp");
    let first_name = harness
        .next_fact_matching(
            "/hue/lights/kitchen-lamp",
            names::name(),
            Duration::from_secs(2),
        )
        .await
        .expect("initial name@1 fact");
    assert_eq!(first_name.payload, json!({ "name": "Kitchen Lamp" }));

    // Stop the adapter and retire its Things cleanly (preserving ThingId memory in the bus).
    assert!(harness.supervisor().stop_adapter(&principal));
    tokio::time::sleep(Duration::from_millis(30)).await;
    harness.supervisor().retire_owned_things(&principal).unwrap();
    harness.drain_events();

    // Rename the SAME Hue rid to "Café Lamp" and add a brand-new light named "Kitchen Lamp".
    {
        let mut cols = bridge.collections.lock();
        cols.insert(
            "device".to_string(),
            json!([
                {
                    "id": DEV_KITCHEN,
                    "metadata": { "name": "Café Lamp Device" },
                    "services": [{ "rid": LIGHT_KITCHEN, "rtype": "light" }]
                },
                {
                    "id": DEV_NEW,
                    "metadata": { "name": "Kitchen Lamp Device 2" },
                    "services": [{ "rid": LIGHT_NEW, "rtype": "light" }]
                }
            ]),
        );
        cols.insert(
            "light".to_string(),
            json!([
                {
                    "id": LIGHT_KITCHEN,
                    "type": "light",
                    "owner": { "rid": DEV_KITCHEN, "rtype": "device" },
                    "metadata": { "name": "Café Lamp" },
                    "on": { "on": true },
                    "dimming": { "brightness": 80.0 }
                },
                {
                    "id": LIGHT_NEW,
                    "type": "light",
                    "owner": { "rid": DEV_NEW, "rtype": "device" },
                    "metadata": { "name": "Kitchen Lamp" },
                    "on": { "on": false }
                }
            ]),
        );
    }

    // Second run: fresh HueAdapter pointed at the same state_dir.
    let second = HueAdapter::build(
        HueAdapterConfig::new(base_url, APP_KEY).with_state_dir(state_dir.clone()),
    )
    .unwrap();
    harness.mount_app(second.app()).await.unwrap();
    second.wait_discovered().await.unwrap();

    // Existing light MUST keep its exact Totem path and ThingId, NOT move to /hue/lights/caf-lamp.
    let restarted_thing_id = harness
        .bus()
        .paths()
        .resolve(&kitchen_path)
        .expect("renamed light must keep /hue/lights/kitchen-lamp");
    assert_eq!(
        restarted_thing_id, original_thing_id,
        "ThingId for the renamed light must be UNCHANGED across restart"
    );
    assert!(
        harness
            .bus()
            .paths()
            .resolve(&Path::new("/hue/lights/caf-lamp").unwrap())
            .is_none(),
        "renamed light must not orphan its path by creating /hue/lights/caf-lamp"
    );

    // And its name@1 fact must update to the new UTF-8 Hue name "Café Lamp".
    let renamed_fact = harness
        .next_fact_matching(
            "/hue/lights/kitchen-lamp",
            names::name(),
            Duration::from_secs(2),
        )
        .await
        .expect("renamed light must emit updated name@1");
    assert_eq!(renamed_fact.thing_id, original_thing_id);
    assert_eq!(renamed_fact.payload, json!({ "name": "Café Lamp" }));

    // The newly added light named "Kitchen Lamp" must receive a fresh non-colliding path.
    let new_light_path = Path::new("/hue/lights/kitchen-lamp-000302").unwrap();
    let new_light_id = harness
        .bus()
        .paths()
        .resolve(&new_light_path)
        .expect("new light must get a fresh non-colliding path");
    assert_ne!(new_light_id, original_thing_id);
    let new_light_name = harness
        .next_fact_matching(
            "/hue/lights/kitchen-lamp-000302",
            names::name(),
            Duration::from_secs(2),
        )
        .await
        .expect("new light must emit its name@1");
    assert_eq!(new_light_name.payload, json!({ "name": "Kitchen Lamp" }));

    harness.shutdown();
    let _ = std::fs::remove_dir_all(&state_dir);
}
#[tokio::test]
async fn hue_mounts_room_scenes_under_rooms_and_distinguishes_zone_scenes() {
    const ROOM_GASTRUM: &str = "40000000-0000-4000-8000-000000000101";
    const GL_GASTRUM: &str = "40000000-0000-4000-8000-000000000201";
    const ZONE_UP: &str = "40000000-0000-4000-8000-000000000102";
    const GL_UP: &str = "40000000-0000-4000-8000-000000000202";
    const ZONE_DOWN: &str = "40000000-0000-4000-8000-000000000103";
    const GL_DOWN: &str = "40000000-0000-4000-8000-000000000203";
    const SCENE_ROOM_DIMRAD: &str = "40000000-0000-4000-8000-000000000501";
    const SCENE_UP_DIMRAD: &str = "40000000-0000-4000-8000-000000000502";
    const SCENE_DOWN_DIMRAD: &str = "40000000-0000-4000-8000-000000000503";

    let mut map = BTreeMap::new();
    map.insert("device".to_string(), json!([]));
    map.insert("light".to_string(), json!([]));
    map.insert(
        "room".to_string(),
        json!([{
            "id": ROOM_GASTRUM,
            "metadata": { "name": "Gästrum", "archetype": "bedroom" },
            "children": [],
            "services": [{ "rid": GL_GASTRUM, "rtype": "grouped_light" }]
        }]),
    );
    map.insert(
        "zone".to_string(),
        json!([
            {
                "id": ZONE_UP,
                "type": "zone",
                "metadata": { "name": "Övervåning", "archetype": "upstairs" },
                "children": [],
                "services": [{ "rid": GL_UP, "rtype": "grouped_light" }]
            },
            {
                "id": ZONE_DOWN,
                "type": "zone",
                "metadata": { "name": "Nedervåning", "archetype": "downstairs" },
                "children": [],
                "services": [{ "rid": GL_DOWN, "rtype": "grouped_light" }]
            }
        ]),
    );
    map.insert(
        "scene".to_string(),
        json!([
            {
                "id": SCENE_ROOM_DIMRAD,
                "type": "scene",
                "metadata": { "name": "Dimrad" },
                "group": { "rid": ROOM_GASTRUM, "rtype": "room" },
                "status": { "active": "inactive" }
            },
            {
                "id": SCENE_UP_DIMRAD,
                "type": "scene",
                "metadata": { "name": "Dimrad" },
                "group": { "rid": ZONE_UP, "rtype": "zone" },
                "status": { "active": "inactive" }
            },
            {
                "id": SCENE_DOWN_DIMRAD,
                "type": "scene",
                "metadata": { "name": "Dimrad" },
                "group": { "rid": ZONE_DOWN, "rtype": "zone" },
                "status": { "active": "inactive" }
            }
        ]),
    );

    let (base_url, _bridge) = start_dynamic_bridge(map).await;
    let harness = TestHarness::new();
    let hue = HueAdapter::build(HueAdapterConfig::new(base_url, APP_KEY)).unwrap();
    harness.mount_app(hue.app()).await.unwrap();
    hue.wait_discovered().await.unwrap();

    for path in [
        "/hue/rooms/g-strum",
        "/hue/rooms/g-strum/scenes/dimrad",
        "/hue/zones/verv-ning",
        "/hue/zones/verv-ning/scenes/dimrad",
        "/hue/zones/nederv-ning",
        "/hue/zones/nederv-ning/scenes/dimrad",
    ] {
        assert!(
            harness.bus().paths().resolve(&Path::new(path).unwrap()).is_some(),
            "{path} must be mounted"
        );
    }

    assert_eq!(
        harness
            .next_fact_matching(
                "/hue/rooms/g-strum/scenes/dimrad",
                names::name(),
                Duration::from_millis(200),
            )
            .await
            .expect("room scene name@1")
            .payload,
        json!({ "name": "Dimrad" })
    );
    assert_eq!(
        harness
            .next_fact_matching(
                "/hue/zones/verv-ning",
                names::name(),
                Duration::from_millis(200),
            )
            .await
            .expect("zone group name@1")
            .payload,
        json!({ "name": "Övervåning" })
    );
    assert_eq!(
        harness
            .next_fact_matching(
                "/hue/zones/verv-ning/scenes/dimrad",
                names::name(),
                Duration::from_millis(200),
            )
            .await
            .expect("upstairs zone scene name@1")
            .payload,
        json!({ "name": "Övervåning: Dimrad" })
    );
    assert_eq!(
        harness
            .next_fact_matching(
                "/hue/zones/nederv-ning/scenes/dimrad",
                names::name(),
                Duration::from_millis(200),
            )
            .await
            .expect("downstairs zone scene name@1")
            .payload,
        json!({ "name": "Nedervåning: Dimrad" })
    );

    harness.shutdown();
}