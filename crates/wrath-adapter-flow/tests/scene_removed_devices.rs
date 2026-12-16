//! A scene is saved from the devices that exist when it is saved: a device removed from the hub
//! a moment before is never kept, however recently it reported its state. A scene saved while
//! the device was still there names it when activated and sets the rest.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use wrath_adapter_flow::{
    scene_activate_request_schema_name, scene_capture_request_schema_name, FlowEngineAdapter,
    FlowEngineConfig, SceneActivateRequest, SceneActivateResponse, SceneCaptureRequest,
    SceneCaptureResponse,
};
use wrath_core::{
    Adapter, BusAction, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};

const KEPT: &str = "/helpers/porch-light";
const REMOVED: &str = "/helpers/old-switch";

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn switch() -> SchemaName {
    SchemaName::parse("switch@1").unwrap()
}

async fn capture(bus: &EventBus, flow: wrath_core::ThingId, owner: &PrincipalId, id: &str) -> SceneCaptureResponse {
    let request = Event::request(
        flow,
        p("/adapters/flow"),
        scene_capture_request_schema_name(),
        serde_json::to_value(SceneCaptureRequest {
            id: id.to_string(),
            name: id.to_string(),
            target: Some(GrantTarget::PathGlob(PathGlob::new("/helpers/**").unwrap())),
            schemas: Some(vec![SchemaPattern::Exact(switch())]),
            ..Default::default()
        })
        .unwrap(),
        3_000,
        owner.clone(),
        Origin::Human,
    );
    let answer = bus.request(request).await.unwrap();
    serde_json::from_value(answer.payload).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scene_never_keeps_a_device_removed_before_it_was_saved_and_names_one_removed_since() {
    let bus = EventBus::new("bus-scene-removed");
    bus.schemas().register(Schema::new(switch(), json!({ "type": "object" }))).unwrap();
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let owner = PrincipalId::new("/principals/owner").unwrap();
    bus.grants().register_principal(owner.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                owner.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let engine = Arc::new(
        FlowEngineAdapter::new(
            FlowEngineConfig::new()
                .with_manager(owner.clone())
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        )
        .unwrap(),
    );
    supervisor.bus().grants().allow_acting_for_callers(engine.manifest().principal.clone());
    supervisor.start_root_adapter(Arc::clone(&engine) as Arc<dyn Adapter>).unwrap();
    engine.wait_ready().await.unwrap();
    let flow = bus.paths().resolve(&p("/adapters/flow")).unwrap();

    for path in [KEPT, REMOVED] {
        let thing = bus.paths().register(p(path), vec![switch()], vec![switch()]).unwrap();
        bus.emit(Event::fact(thing, p(path), switch(), json!({ "on": true }), owner.clone(), Origin::Human))
            .unwrap();
    }
    // A passive report alone must never turn into a command.
    let passive = p("/helpers/passive");
    let thing = bus.paths().register(passive.clone(), vec![switch()], vec![]).unwrap();
    bus.emit(Event::fact(thing, passive, switch(), json!({"on":true}), owner.clone(), Origin::Human)).unwrap();
    // The engine has heard both switches once a scene keeps both.
    let mut both = None;
    for _ in 0..200 {
        let saved = capture(&bus, flow, &owner, "before").await;
        assert!(saved.ok, "{:?}", saved.error);
        if saved.devices == 2 && saved.left_out.iter().any(|out| out.path == "/helpers/passive") {
            both = Some(saved);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(both.is_some(), "the engine never heard both switches");

    // The old switch is removed; a scene saved now holds only what is still in the hub.
    bus.paths().unmount(&p(REMOVED)).unwrap();
    let after = capture(&bus, flow, &owner, "after").await;
    assert!(after.ok, "{:?}", after.error);
    let kept: Vec<&str> = after
        .scene
        .as_ref()
        .map(|scene| scene.entries.iter().map(|entry| entry.target_path.as_str()).collect())
        .unwrap_or_default();
    assert_eq!(kept, [KEPT], "a scene saved after the switch was removed still holds it: {after:?}");
    assert_eq!(after.devices, 1, "{after:?}");

    // The scene saved before the removal says, when listed, that the switch is gone.
    let listed = bus
        .request(Event::request(
            flow,
            p("/adapters/flow"),
            wrath_adapter_flow::scene_list_request_schema_name(),
            json!({}),
            3_000,
            owner.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    let listed: wrath_adapter_flow::SceneListResponse = serde_json::from_value(listed.payload).unwrap();
    assert_eq!(listed.gone.get("before").map(Vec::as_slice), Some(&[REMOVED.to_string()][..]), "{listed:?}");
    assert!(!listed.gone.contains_key("after"), "{listed:?}");

    // Activation still tries the remaining switch. No adapter answers for it in this test.
    let answer = bus
        .request(Event::request(
            flow,
            p("/adapters/flow"),
            scene_activate_request_schema_name(),
            serde_json::to_value(SceneActivateRequest { id: "before".to_string(), deadline_ms: Some(2_000) }).unwrap(),
            8_000,
            owner.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    let activated: SceneActivateResponse = serde_json::from_value(answer.payload).unwrap();
    assert!(!activated.ok, "{activated:?}");
    assert_eq!(activated.confirmed, 0);
    assert_eq!(activated.refused_paths, [KEPT], "{activated:?}");
    assert!(activated.error.as_deref().is_some_and(|error| error.contains("could not be found")));
    assert_eq!(activated.unresolved_paths, [REMOVED], "{activated:?}");
    assert_eq!(activated.requested, 1, "the rest of the scene is still sent: {activated:?}");

    supervisor.shutdown_all();
}
