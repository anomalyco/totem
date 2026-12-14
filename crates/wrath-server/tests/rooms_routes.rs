//! The room routes: create, rename and delete rooms, move a device into a room or out of every
//! room, give a device a name or restore its own, with the errors and role rules of each.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::{mpsc, watch, Notify};

use async_trait::async_trait;
use serde_json::{json, Value};
use axum::{body::{to_bytes, Body}, http::Request, Router};
use tower::ServiceExt;
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, EventBus, Grant, GrantEffect, GrantTarget, Path, PathGlob, PrincipalId,
    PrincipalKind, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use wrath_routines::rooms::HomeLayout;
use wrath_server::{RoomsActor, RoomsStore, ServerAdapter};

struct Reply {
    status: u16,
    body: Value,
}

// Drive the router directly so dropping a request cancels its handler synchronously.
struct Capture(AdapterManifest, mpsc::Sender<AdapterContext>);

#[async_trait]
impl Adapter for Capture {
    fn manifest(&self) -> &AdapterManifest { &self.0 }

    async fn run(&self, ctx: AdapterContext, mut stop: watch::Receiver<bool>) -> Result<(), CoreError> {
        self.1.send(ctx).await.unwrap();
        let _ = stop.changed().await;
        Ok(())
    }
}

/// Keeps the layout in memory and lets the members in `allowed` change it.
#[derive(Default)]
struct MemoryRooms {
    layout: Mutex<HomeLayout>,
    saves: Mutex<Vec<String>>,
    allowed: BTreeSet<String>,
    gate: OnceLock<SaveGate>,
}

#[derive(Default)]
struct SaveGate {
    saving: Notify,
    release: Notify,
    loads: AtomicUsize,
}

#[async_trait]
impl RoomsStore for MemoryRooms {
    async fn load(&self) -> Result<HomeLayout, String> {
        if let Some(gate) = self.gate.get() {
            gate.loads.fetch_add(1, Ordering::SeqCst);
        }
        Ok(self.layout.lock().unwrap().clone())
    }

    async fn save(&self, layout: HomeLayout, by: &PrincipalId) -> Result<(), String> {
        if let Some(gate) = self.gate.get() {
            if self.saves.lock().unwrap().is_empty() {
                gate.saving.notify_one();
                gate.release.notified().await;
            }
        }
        *self.layout.lock().unwrap() = layout;
        self.saves.lock().unwrap().push(by.to_string());
        Ok(())
    }

    async fn may_change(&self, principal: &PrincipalId) -> bool {
        self.allowed.contains(principal.as_str())
    }
}

struct Hub {
    supervisor: Arc<Supervisor>,
    router: Router,
    root: String,
    family: String,
    guest: String,
    store: Arc<MemoryRooms>,
    writer: Arc<RoomsActor>,
    bus: Arc<EventBus>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

fn token_for(bus: &EventBus, who: &PrincipalId) -> String {
    for action in [BusAction::Emit, BusAction::Receive] {
        bus.grants()
            .add_grant(Grant::new(
                who.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    bus.grants()
        .mint_stream_token(who, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap()
}

async fn start(with_store: bool) -> Hub {
    let bus = EventBus::new("home");
    let family = PrincipalId::new("/principals/sam").unwrap();
    let guest = PrincipalId::new("/principals/visitor").unwrap();
    for member in [&family, &guest] {
        bus.grants()
            .register_principal(member.clone(), PrincipalKind::Human, SubscriberClass::Standard);
    }
    let switch = SchemaName::parse("switch@1").unwrap();
    for (path, owner) in [
        ("/helpers/guest-mode", "/adapters/helpers"),
        ("/home/kitchen/pendants", "/adapters/mqtt"),
        ("/shelly/plug", "/adapters/shelly"),
    ] {
        bus.paths()
            .register_owned(
                Path::new(path).unwrap(),
                vec![switch.clone()],
                vec![],
                PrincipalId::new(owner).unwrap(),
            )
            .unwrap();
    }
    let store = Arc::new(MemoryRooms {
        allowed: BTreeSet::from([family.to_string()]),
        ..MemoryRooms::default()
    });
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let (tx, mut rx) = mpsc::channel(1);
    supervisor.start_root_adapter(Arc::new(Capture(ServerAdapter::default_manifest(), tx))).unwrap();
    let ctx = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
    let (writer, _) = RoomsActor::start(store.clone());
    let hub = Hub {
        supervisor,
        router: wrath_server::build_hub_router(ctx, wrath_server::UiAssets::None, None,
            with_store.then(|| writer.clone()), None).0,
        writer,
        root: token_for(&bus, &PrincipalId::root()),
        family: token_for(&bus, &family),
        guest: token_for(&bus, &guest),
        store,
        bus,
    };
    assert_eq!(hub.send("GET", "/v1/devices", &hub.root, None).await.status, 200);
    hub
}

impl Hub {
    async fn send(&self, method: &str, path: &str, token: &str, body: Option<&str>) -> Reply {
        let request = Request::builder().method(method).uri(path)
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body.unwrap_or_default().to_owned())).unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        Reply { status, body: serde_json::from_slice(&bytes).unwrap() }
    }

    fn id_of(&self, path: &str) -> String {
        self.bus
            .paths()
            .resolve(&Path::new(path).unwrap())
            .unwrap()
            .id
            .to_string()
    }

    async fn device(&self, path: &str) -> Value {
        let reply = self.send("GET", "/v1/devices", &self.root, None).await;
        reply.body["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|device| device["path"] == path)
            .cloned()
            .unwrap()
    }

    async fn rooms(&self) -> Vec<(String, String, u64)> {
        let reply = self.send("GET", "/v1/rooms", &self.root, None).await;
        reply.body["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|room| {
                (
                    room["id"].as_str().unwrap().to_owned(),
                    room["name"].as_str().unwrap().to_owned(),
                    room["device_count"].as_u64().unwrap(),
                )
            })
            .collect()
    }
}

fn error(reply: &Reply) -> (u16, &str, Option<&str>) {
    (
        reply.status,
        reply.body["error"]["code"].as_str().unwrap_or_default(),
        reply.body["error"]["field"].as_str(),
    )
}

#[tokio::test]
async fn rooms_are_created_renamed_filled_and_deleted() {
    let hub = start(true).await;
    let room = |id: &str, name: &str, count: u64| (id.to_owned(), name.to_owned(), count);

    // A device under its integration's own root is in no room; a per-room path suggests one.
    let helper = hub.device("/helpers/guest-mode").await;
    assert_eq!(
        (&helper["room"], &helper["room_id"], &helper["room_source"]),
        (&Value::Null, &Value::Null, &Value::Null)
    );
    let pendants = hub.device("/home/kitchen/pendants").await;
    assert_eq!((pendants["room"].clone(), pendants["room_source"].clone()), (json!("Kitchen"), json!("suggested")));
    assert_eq!(hub.rooms().await, [room("kitchen", "Kitchen", 1)]);

    let made = hub.send("POST", "/v1/rooms", &hub.root, Some(r#"{"name":"Office"}"#)).await;
    assert_eq!(made.status, 201);
    assert_eq!(made.body, json!({"room": {"id": "office", "name": "Office", "device_count": 0}}));
    assert_eq!(hub.rooms().await, [room("office", "Office", 0), room("kitchen", "Kitchen", 1)]);

    for (body, expected) in [
        (r#"{"name":"OFFICE"}"#, (409, "room_exists", None)),
        (r#"{"name":"kitchen"}"#, (409, "room_exists", None)),
        (r#"{"name":"   "}"#, (422, "invalid_field", Some("name"))),
        (r#"{"name":"Two\tparts"}"#, (422, "invalid_field", Some("name"))),
    ] {
        let reply = hub.send("POST", "/v1/rooms", &hub.root, Some(body)).await;
        assert_eq!(error(&reply), expected, "{body}");
    }
    let long = json!({ "name": "x".repeat(41) }).to_string();
    let reply = hub.send("POST", "/v1/rooms", &hub.root, Some(&long)).await;
    assert_eq!(error(&reply), (422, "invalid_field", Some("name")));

    let helper_id = hub.id_of("/helpers/guest-mode");
    let moved = hub.send(
        "PUT",
        &format!("/v1/devices/{helper_id}/room"),
        &hub.root,
        Some(r#"{"room":"office"}"#),
    )
    .await;
    assert_eq!(moved.status, 200, "{}", moved.body);
    assert_eq!(moved.body["device"]["room"], "Office");
    assert_eq!(moved.body["device"]["room_id"], "office");
    assert_eq!(moved.body["device"]["room_source"], "assigned");

    let route = format!("/v1/devices/{helper_id}/room");
    let reply = hub.send("PUT", &route, &hub.root, Some(r#"{"room":"attic"}"#)).await;
    assert_eq!(error(&reply), (404, "unknown_room", None));
    let reply = hub.send("PUT", &route, &hub.root, Some("{}")).await;
    assert_eq!(error(&reply), (422, "invalid_field", Some("room")));
    let nobody = uuid::Uuid::nil();
    let reply = hub.send(
        "PUT",
        &format!("/v1/devices/{nobody}/room"),
        &hub.root,
        Some(r#"{"room":"office"}"#),
    )
    .await;
    assert_eq!(error(&reply), (404, "unknown_device", None));

    let renamed = hub.send("PATCH", "/v1/rooms/office", &hub.root, Some(r#"{"name":"Study"}"#)).await;
    assert_eq!(renamed.status, 200);
    assert_eq!(renamed.body, json!({"room": {"id": "office", "name": "Study", "device_count": 1}}));
    let reply = hub.send("PATCH", "/v1/rooms/attic", &hub.root, Some(r#"{"name":"Loft"}"#)).await;
    assert_eq!(error(&reply), (404, "unknown_room", None));
    let reply = hub.send("PATCH", "/v1/rooms/office", &hub.root, Some(r#"{"name":"Kitchen"}"#)).await;
    assert_eq!(error(&reply), (409, "room_exists", None));

    let device_route = format!("/v1/devices/{helper_id}");
    let named = hub.send("PATCH", &device_route, &hub.root, Some(r#"{"name":"Guest mode"}"#)).await;
    assert_eq!(named.status, 200);
    assert_eq!(named.body["device"]["user_name"], "Guest mode");
    assert_eq!((named.body["device"]["name"].clone(), named.body["device"]["own_name"].clone()), (json!("Guest mode"), json!("Guest Mode")));
    let reply = hub.send("PATCH", &device_route, &hub.root, Some(r#"{"name":""}"#)).await;
    assert_eq!(error(&reply), (422, "invalid_field", Some("name")));
    let restored = hub.send("PATCH", &device_route, &hub.root, Some(r#"{"name":null}"#)).await;
    assert_eq!(restored.body["device"]["name"], "Guest Mode");
    assert_eq!(restored.body["device"].get("user_name"), Some(&Value::Null));

    assert_eq!(hub.rooms().await, [room("office", "Study", 1), room("kitchen", "Kitchen", 1)]);

    let deleted = hub.send("DELETE", "/v1/rooms/office", &hub.root, None).await;
    assert_eq!(deleted.body, json!({"id": "office", "removed": true, "devices_unassigned": 1}));
    let helper = hub.device("/helpers/guest-mode").await;
    assert_eq!((helper["room"].clone(), helper["room_source"].clone()), (Value::Null, json!("assigned")));

    // Moving a device into a suggested room stores that room.
    let plug = hub.id_of("/shelly/plug");
    let moved = hub.send("PUT", &format!("/v1/devices/{plug}/room"), &hub.root, Some(r#"{"room":"kitchen"}"#)).await;
    assert_eq!(moved.body["device"]["room"], "Kitchen");
    assert_eq!(hub.store.layout.lock().unwrap().rooms.len(), 1);

    // Deleting a suggested room takes its devices out for good.
    let deleted = hub.send("DELETE", "/v1/rooms/kitchen", &hub.root, None).await;
    assert_eq!(deleted.body["devices_unassigned"], 2);
    assert!(hub.rooms().await.is_empty());
    assert_eq!(hub.device("/home/kitchen/pendants").await["room"], Value::Null);
    let reply = hub.send("DELETE", "/v1/rooms/kitchen", &hub.root, None).await;
    assert_eq!(error(&reply), (404, "unknown_room", None));

    let layout = hub.store.layout.lock().unwrap().clone();
    assert_eq!(layout.device_rooms.get("/home/kitchen/pendants"), Some(&None));
    assert!(layout.rooms.is_empty());
    let root = PrincipalId::root().to_string();
    assert!(hub.store.saves.lock().unwrap().iter().all(|by| *by == root));
}

#[tokio::test]
async fn family_members_may_change_rooms_and_guests_may_not() {
    let hub = start(true).await;
    let made = hub.send("POST", "/v1/rooms", &hub.family, Some(r#"{"name":"Garage"}"#)).await;
    assert_eq!(made.status, 201);
    let plug = hub.id_of("/shelly/plug");
    for (method, path, body) in [
        ("POST", "/v1/rooms".to_owned(), Some(r#"{"name":"Den"}"#)),
        ("PATCH", "/v1/rooms/garage".to_owned(), Some(r#"{"name":"Shed"}"#)),
        ("DELETE", "/v1/rooms/garage".to_owned(), None),
        ("PUT", format!("/v1/devices/{plug}/room"), Some(r#"{"room":"garage"}"#)),
        ("PATCH", format!("/v1/devices/{plug}"), Some(r#"{"name":"Kettle"}"#)),
    ] {
        let reply = hub.send(method, &path, &hub.guest, body).await;
        assert_eq!(error(&reply), (403, "not_allowed", None), "{method} {path}");
    }
    // A guest still reads rooms.
    let reply = hub.send("GET", "/v1/rooms", &hub.guest, None).await;
    assert_eq!(reply.body["rooms"][0]["name"], "Garage");
    assert_eq!(*hub.store.saves.lock().unwrap(), ["/principals/sam"]);
}

#[tokio::test]
async fn without_a_store_rooms_are_listed_and_changes_say_not_available() {
    let hub = start(false).await;
    assert_eq!(hub.rooms().await, [("kitchen".to_owned(), "Kitchen".to_owned(), 1)]);
    let reply = hub.send("POST", "/v1/rooms", &hub.root, Some(r#"{"name":"Den"}"#)).await;
    assert_eq!(error(&reply), (501, "not_available", None));
}
#[tokio::test]
async fn hue_utf8_room_names_and_room_scenes_flow_through_http_devices_and_rooms() {
    let hub = start(true).await;
    let switch = SchemaName::parse("switch@1").unwrap();
    hub.bus.schemas().register(wrath_adapter_sdk::schemas::scene_schema()).unwrap();
    let name_schema = SchemaName::parse("name@1").unwrap();
    hub.bus
        .schemas()
        .register(wrath_core::Schema::new(name_schema.clone(), json!({})).with_retained(true))
        .unwrap();
    let hue_owner = PrincipalId::new("/adapters/hue").unwrap();
    hub.bus.grants().register_principal(hue_owner.clone(), PrincipalKind::Adapter, SubscriberClass::Standard);
    hub.bus
        .grants()
        .add_grant(Grant::new(
            hue_owner.clone(),
            BusAction::Emit,
            GrantTarget::PathGlob(PathGlob::new("/hue/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let scene_path = "/hue/rooms/g-strum/scenes/dimrad";
    for (path, display, command) in [
        ("/hue/rooms/g-strum", "Gästrum", switch.clone()),
        ("/hue/rooms/g-strum/taklampa", "Taklampa", switch),
        (scene_path, "Dimrad", wrath_adapter_sdk::schemas::scene()),
    ] {
        let thing_id = hub
            .bus
            .paths()
            .register_owned(
                Path::new(path).unwrap(),
                vec![command.clone(), name_schema.clone()],
                vec![command],
                hue_owner.clone(),
            )
            .unwrap();
        let ev = wrath_core::Event::fact(
            thing_id,
            Path::new(path).unwrap(),
            name_schema.clone(),
            json!({ "name": display }),
            hue_owner.clone(),
            wrath_core::Origin::Adapter,
        );
        hub.bus.emit(ev).unwrap();
    }

    let lamp = hub.device("/hue/rooms/g-strum/taklampa").await;
    assert_eq!(lamp["room"], "Gästrum");
    assert_eq!(lamp["room_id"], "g-strum");
    assert_eq!(lamp["name"], "Taklampa");

    let plain = hub.send("GET", "/v1/devices", &hub.root, None).await;
    assert!(plain.body.get("integration_scenes").is_none());
    let scoped = hub.send("GET", "/v1/devices?policy=true", &hub.root, None).await;
    assert_eq!(plain.body["devices"], scoped.body["devices"]);
    assert!(scoped.body["devices"].as_array().unwrap().iter().all(|d| d["path"] != scene_path));
    let scene = &scoped.body["integration_scenes"][0];
    assert_eq!(scene["path"], scene_path);
    assert_eq!(scene["room"], "Gästrum");
    assert_eq!(scene["room_id"], "g-strum");
    assert_eq!(scene["name"], "Dimrad");
    let names_only = hub.bus.grants().mint_stream_token(
        &PrincipalId::root(), GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Exact(name_schema), 600,
    ).unwrap().encode_bearer().unwrap();
    let limited = hub.send("GET", "/v1/devices?policy=true", &names_only, None).await;
    assert_eq!(limited.status, 200);
    assert!(limited.body.get("integration_scenes").is_none());

    let rooms = hub.rooms().await;
    assert!(
        rooms
            .iter()
            .any(|(id, name, count)| id == "g-strum" && name == "Gästrum" && *count == 2),
        "expected Gästrum with 2 devices in GET /v1/rooms, got {rooms:?}"
    );
    assert!(
        !rooms.iter().any(|(_, name, _)| name == "G Strum"),
        "must not leak ASCII-slug G Strum: {rooms:?}"
    );
}

#[tokio::test]
async fn removal_and_http_edits_share_one_writer_in_either_order() {
    for remove_first in [false, true] {
        let hub = start(true).await;
        let gate = hub.store.gate.get_or_init(SaveGate::default);
        let path = "/shelly/plug";
        {
            let mut layout = hub.store.layout.lock().unwrap();
            layout.device_names.insert(path.into(), "Plug".into());
            layout.device_rooms.insert(path.into(), None);
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut remove = Box::pin(hub.writer.forget_devices(vec![Path::new(path).unwrap()]));
            let mut edit = Box::pin(hub.send("POST", "/v1/rooms", &hub.family, Some(r#"{"name":"Den"}"#)));
            for cleanup in [remove_first, !remove_first] {
                if cleanup {
                    assert!(futures_util::poll!(&mut remove).is_pending());
                } else {
                    assert!(futures_util::poll!(&mut edit).is_pending());
                }
                if cleanup == remove_first { gate.saving.notified().await; }
            }
            assert_eq!(gate.loads.load(Ordering::SeqCst), 1);
            gate.release.notify_one();
            remove.await.unwrap();
            assert_eq!(edit.await.status, 201);
            let layout = hub.store.load().await.unwrap();
            assert_eq!(layout.rooms[0].name, "Den");
            assert!(!layout.device_rooms.contains_key(path));
            assert!(!layout.device_names.contains_key(path));
            assert_eq!(hub.store.saves.lock().unwrap().len(), 2);
        }).await.expect("room writer stalled");
    }
}

#[tokio::test]
async fn simultaneous_room_edits_preserve_both_writes_and_reject_duplicates() {
    let hub = start(true).await;
    let gate = hub.store.gate.get_or_init(SaveGate::default);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let create = |body| Box::pin(hub.send("POST", "/v1/rooms", &hub.family, Some(body)));
        let mut first = create(r#"{"name":"Office"}"#);
        assert!(futures_util::poll!(&mut first).is_pending());
        gate.saving.notified().await;
        drop(first); // A save in progress must finish.
        let mut cancelled = create(r#"{"name":"Den"}"#);
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        drop(cancelled); // A queued edit must not run.
        let mut study = create(r#"{"name":"Study"}"#);
        let mut den = create(r#"{"name":"Den"}"#);
        let mut duplicate = create(r#"{"name":"Study"}"#);
        for request in [&mut study, &mut den, &mut duplicate] {
            assert!(futures_util::poll!(request).is_pending());
        }
        assert_eq!(gate.loads.load(Ordering::SeqCst), 1);
        gate.release.notify_one();
        assert_eq!((study.await.status, den.await.status, duplicate.await.status), (201, 201, 409));
        let layout = hub.store.load().await.unwrap();
        let names: Vec<_> = layout.rooms.iter().map(|room| room.name.as_str()).collect();
        assert_eq!(names, ["Office", "Study", "Den"]);
    }).await.expect("room writer stalled");
}
