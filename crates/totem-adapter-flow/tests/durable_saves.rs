//! "Saved" means written: the engine writes a routine or scene to its store before it answers,
//! and a write that fails is answered as a failure with nothing changed.

use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::{Value, json};
use totem_adapter_flow::{
    FlowEngineAdapter, FlowEngineConfig, FlowSpec, RoutineStore, SceneSpec,
    flow_list_request_schema_name, flow_remove_request_schema_name,
    flow_upsert_request_schema_name, scene_capture_request_schema_name,
    scene_list_request_schema_name, scene_remove_request_schema_name,
    scene_rename_request_schema_name,
};
use totem_core::{
    Adapter, BusAction, Event, EventBus, Grant, GrantEffect, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, PrincipalKind, SchemaPattern, SubscriberClass, Supervisor,
};

/// A store that keeps what it is given, or refuses every write while `failing`.
#[derive(Debug, Default)]
struct Store {
    failing: Mutex<bool>,
    flows: Mutex<Vec<String>>,
    scenes: Mutex<Vec<(String, String)>>,
}

impl Store {
    fn check(&self) -> Result<(), String> {
        if *self.failing.lock() { Err("disk full".to_owned()) } else { Ok(()) }
    }
}

impl RoutineStore for Store {
    fn save_flow(&self, spec: &FlowSpec) -> Result<(), String> {
        self.check()?;
        self.flows.lock().push(spec.id.clone());
        Ok(())
    }
    fn remove_flow(&self, id: &str) -> Result<(), String> {
        self.check()?;
        self.flows.lock().retain(|flow| flow != id);
        Ok(())
    }
    fn save_scene(&self, scene: &SceneSpec) -> Result<(), String> {
        self.check()?;
        let mut scenes = self.scenes.lock();
        scenes.retain(|(id, _)| *id != scene.id);
        scenes.push((scene.id.clone(), scene.name.clone()));
        Ok(())
    }
    fn remove_scene(&self, id: &str) -> Result<(), String> {
        self.check()?;
        self.scenes.lock().retain(|(scene, _)| scene != id);
        Ok(())
    }
}

struct Engine {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    flows: Arc<FlowEngineAdapter>,
    admin: PrincipalId,
    store: Arc<Store>,
}

async fn engine(initial: Vec<SceneSpec>) -> Engine {
    let bus = EventBus::new("bus-durable-saves");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let admin = PrincipalId::new("/principals/admin").unwrap();
    bus.grants().register_principal(admin.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                admin.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let store = Arc::new(Store::default());
    let config = FlowEngineConfig::new()
        .with_initial_scenes(initial)
        .with_manager(admin.clone())
        .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any)
        .with_store(Arc::clone(&store) as Arc<dyn RoutineStore>);
    let flows = Arc::new(FlowEngineAdapter::new(config).unwrap());
    supervisor.start_root_adapter(Arc::clone(&flows) as Arc<dyn Adapter>).unwrap();
    flows.wait_ready().await.unwrap();
    Engine { bus, supervisor, flows, admin, store }
}

impl Engine {
    async fn ask(&self, schema: totem_core::SchemaName, payload: Value) -> Value {
        let path = Path::new("/adapters/flow").unwrap();
        let thing = self.bus.paths().resolve(&path).unwrap();
        let request = Event::request(thing, path, schema, payload, 2_000, self.admin.clone(), Origin::Human);
        self.bus.request(request).await.unwrap().payload
    }

    async fn flow_ids(&self) -> Vec<String> {
        let listed = self.ask(flow_list_request_schema_name(), json!({})).await;
        listed["flows"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().to_owned()).collect()
    }

    async fn scene_names(&self) -> Vec<String> {
        let listed = self.ask(scene_list_request_schema_name(), json!({})).await;
        listed["scenes"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap().to_owned()).collect()
    }
}

fn routine(id: &str) -> Value {
    json!({ "spec": {
        "id": id,
        "trigger_route": {
            "filter": {
                "target": { "kind": "exact_path", "value": "/home/hall/motion" },
                "schema": { "kind": "exact", "value": "motion@1" },
                "include_retained": false
            },
            "delivery": { "class": "latest", "capacity": 8 },
            "execution_mode": { "mode": "single" }
        },
        "emit_actions": [{
            "kind": "emit_request",
            "target_path": "/home/hall/light",
            "schema": "switch@1",
            "deadline_ms": 2000,
            "payload_override": { "on": true }
        }]
    }})
}

#[tokio::test]
async fn a_routine_is_answered_as_saved_only_after_it_is_written() {
    let engine = engine(vec![]).await;
    let saved = engine.ask(flow_upsert_request_schema_name(), routine("hall-motion")).await;
    assert_eq!(saved["ok"], json!(true), "{saved}");
    assert_eq!(*engine.store.flows.lock(), ["hall-motion"], "answered before it was written");

    *engine.store.failing.lock() = true;
    let refused = engine.ask(flow_upsert_request_schema_name(), routine("not-written")).await;
    assert_eq!(refused["ok"], json!(false), "{refused}");
    assert_eq!(refused["error"], json!("The hub couldn't write this to its storage, so nothing was saved."));
    assert_eq!(engine.flow_ids().await, ["hall-motion"], "a routine it could not keep is not run");

    let kept = engine.ask(flow_remove_request_schema_name(), json!({ "id": "hall-motion" })).await;
    assert_eq!(kept["ok"], json!(false), "{kept}");
    assert_eq!(engine.flow_ids().await, ["hall-motion"], "a removal that was not written changes nothing");
}

#[tokio::test]
async fn a_scene_change_that_is_not_written_changes_nothing() {
    let engine = engine(vec![]).await;
    let captured = engine
        .ask(scene_capture_request_schema_name(), json!({ "id": "scene-evening", "name": "Evening" }))
        .await;
    assert_eq!(captured["ok"], json!(true), "{captured}");
    assert_eq!(*engine.store.scenes.lock(), [("scene-evening".to_owned(), "Evening".to_owned())]);

    *engine.store.failing.lock() = true;
    let new = engine
        .ask(scene_capture_request_schema_name(), json!({ "id": "scene-night", "name": "Night" }))
        .await;
    assert_eq!(new["ok"], json!(false), "{new}");
    let renamed = engine
        .ask(scene_rename_request_schema_name(), json!({ "id": "scene-evening", "name": "Dusk" }))
        .await;
    assert_eq!(renamed["ok"], json!(false), "{renamed}");
    let removed = engine.ask(scene_remove_request_schema_name(), json!({ "id": "scene-evening" })).await;
    assert_eq!(removed["ok"], json!(false), "{removed}");
    assert_eq!(engine.scene_names().await, ["Evening"]);
}

#[tokio::test]
async fn restart_keeps_committed_scenes_and_does_not_restore_removed_ones() {
    let scene = serde_json::from_value(json!({"id": "old", "name": "Old", "captured_by": "/principals/admin"})).unwrap();
    let engine = engine(vec![scene]).await;
    assert_eq!(engine.scene_names().await, ["Old"]);
    for (schema, payload) in [
        (scene_remove_request_schema_name(), json!({"id": "old"})),
        (scene_capture_request_schema_name(), json!({"id": "new", "name": "New"})),
        (scene_rename_request_schema_name(), json!({"id": "new", "name": "Dusk"})),
    ] {
        assert_eq!(engine.ask(schema, payload).await["ok"], true);
    }
    let principal = &engine.flows.manifest().principal;
    assert!(engine.supervisor.stop_adapter(principal));
    engine.supervisor.retire_owned_things(principal).unwrap();
    engine.supervisor.start_root_adapter(engine.flows.clone()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let control = Path::new("/adapters/flow").unwrap();
        while engine.bus.paths().resolve(&control).is_none() {
            tokio::task::yield_now().await;
        }
        engine.flows.wait_ready().await.unwrap();
    }).await.unwrap();
    assert_eq!(engine.scene_names().await, ["Dusk"]);
}
