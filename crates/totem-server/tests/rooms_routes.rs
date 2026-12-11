//! The room routes: create, rename and delete rooms, move a device into a room or out of every
//! room, give a device a name or restore its own, with the errors and role rules of each.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use totem_core::{
    BusAction, EventBus, Grant, GrantEffect, GrantTarget, Path, PathGlob, PrincipalId,
    PrincipalKind, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use totem_routines::rooms::HomeLayout;
use totem_server::{RoomsStore, ServerAdapter};

struct Reply {
    status: u16,
    body: Value,
}

async fn send(addr: SocketAddr, method: &str, path: &str, token: &str, body: Option<&str>) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n"
    );
    match body {
        Some(body) => request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )),
        None => request.push_str("\r\n"),
    }
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes).await;
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&bytes[..split]).into_owned();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let rest = String::from_utf8_lossy(&bytes[split + 4..]).into_owned();
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        rest.split("\r\n").nth(1).unwrap_or_default().to_owned()
    } else {
        rest
    };
    Reply {
        status,
        body: serde_json::from_str(&body).unwrap_or(Value::Null),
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
    queued: Notify,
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
        if let Some(gate) = self.gate.get() {
            if gate.loads.load(Ordering::SeqCst) != 0 {
                gate.queued.notify_one();
            }
        }
        self.allowed.contains(principal.as_str())
    }
}

struct Hub {
    supervisor: Arc<Supervisor>,
    addr: SocketAddr,
    root: String,
    family: String,
    guest: String,
    store: Arc<MemoryRooms>,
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = ServerAdapter::with_listener(listener).unwrap();
    if with_store {
        server = server.with_rooms(Arc::clone(&store) as Arc<dyn RoomsStore>);
    }
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(Arc::new(server)).unwrap();
    let hub = Hub {
        supervisor,
        addr,
        root: token_for(&bus, &PrincipalId::root()),
        family: token_for(&bus, &family),
        guest: token_for(&bus, &guest),
        store,
        bus,
    };
    assert_eq!(send(addr, "GET", "/v1/devices", &hub.root, None).await.status, 200);
    hub
}

impl Hub {
    fn id_of(&self, path: &str) -> String {
        self.bus
            .paths()
            .resolve(&Path::new(path).unwrap())
            .unwrap()
            .id
            .to_string()
    }

    async fn device(&self, path: &str) -> Value {
        let reply = send(self.addr, "GET", "/v1/devices", &self.root, None).await;
        reply.body["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|device| device["path"] == path)
            .cloned()
            .unwrap()
    }

    async fn rooms(&self) -> Vec<(String, String, u64)> {
        let reply = send(self.addr, "GET", "/v1/rooms", &self.root, None).await;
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

    let made = send(hub.addr, "POST", "/v1/rooms", &hub.root, Some(r#"{"name":"Office"}"#)).await;
    assert_eq!(made.status, 201);
    assert_eq!(made.body, json!({"room": {"id": "office", "name": "Office", "device_count": 0}}));
    assert_eq!(hub.rooms().await, [room("office", "Office", 0), room("kitchen", "Kitchen", 1)]);

    for (body, expected) in [
        (r#"{"name":"OFFICE"}"#, (409, "room_exists", None)),
        (r#"{"name":"kitchen"}"#, (409, "room_exists", None)),
        (r#"{"name":"   "}"#, (422, "invalid_field", Some("name"))),
        (r#"{"name":"Two\tparts"}"#, (422, "invalid_field", Some("name"))),
    ] {
        let reply = send(hub.addr, "POST", "/v1/rooms", &hub.root, Some(body)).await;
        assert_eq!(error(&reply), expected, "{body}");
    }
    let long = json!({ "name": "x".repeat(41) }).to_string();
    let reply = send(hub.addr, "POST", "/v1/rooms", &hub.root, Some(&long)).await;
    assert_eq!(error(&reply), (422, "invalid_field", Some("name")));

    let helper_id = hub.id_of("/helpers/guest-mode");
    let moved = send(
        hub.addr,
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
    let reply = send(hub.addr, "PUT", &route, &hub.root, Some(r#"{"room":"attic"}"#)).await;
    assert_eq!(error(&reply), (404, "unknown_room", None));
    let reply = send(hub.addr, "PUT", &route, &hub.root, Some("{}")).await;
    assert_eq!(error(&reply), (422, "invalid_field", Some("room")));
    let nobody = uuid::Uuid::nil();
    let reply = send(
        hub.addr,
        "PUT",
        &format!("/v1/devices/{nobody}/room"),
        &hub.root,
        Some(r#"{"room":"office"}"#),
    )
    .await;
    assert_eq!(error(&reply), (404, "unknown_device", None));

    let renamed = send(hub.addr, "PATCH", "/v1/rooms/office", &hub.root, Some(r#"{"name":"Study"}"#)).await;
    assert_eq!(renamed.status, 200);
    assert_eq!(renamed.body, json!({"room": {"id": "office", "name": "Study", "device_count": 1}}));
    let reply = send(hub.addr, "PATCH", "/v1/rooms/attic", &hub.root, Some(r#"{"name":"Loft"}"#)).await;
    assert_eq!(error(&reply), (404, "unknown_room", None));
    let reply = send(hub.addr, "PATCH", "/v1/rooms/office", &hub.root, Some(r#"{"name":"Kitchen"}"#)).await;
    assert_eq!(error(&reply), (409, "room_exists", None));

    let device_route = format!("/v1/devices/{helper_id}");
    let named = send(hub.addr, "PATCH", &device_route, &hub.root, Some(r#"{"name":"Guest mode"}"#)).await;
    assert_eq!(named.status, 200);
    assert_eq!(named.body["device"]["user_name"], "Guest mode");
    assert_eq!((named.body["device"]["name"].clone(), named.body["device"]["own_name"].clone()), (json!("Guest mode"), json!("Guest Mode")));
    let reply = send(hub.addr, "PATCH", &device_route, &hub.root, Some(r#"{"name":""}"#)).await;
    assert_eq!(error(&reply), (422, "invalid_field", Some("name")));
    let restored = send(hub.addr, "PATCH", &device_route, &hub.root, Some(r#"{"name":null}"#)).await;
    assert_eq!(restored.body["device"]["name"], "Guest Mode");
    assert_eq!(restored.body["device"].get("user_name"), Some(&Value::Null));

    assert_eq!(hub.rooms().await, [room("office", "Study", 1), room("kitchen", "Kitchen", 1)]);

    let deleted = send(hub.addr, "DELETE", "/v1/rooms/office", &hub.root, None).await;
    assert_eq!(deleted.body, json!({"id": "office", "removed": true, "devices_unassigned": 1}));
    let helper = hub.device("/helpers/guest-mode").await;
    assert_eq!((helper["room"].clone(), helper["room_source"].clone()), (Value::Null, json!("assigned")));

    // Moving a device into a suggested room stores that room.
    let plug = hub.id_of("/shelly/plug");
    let moved = send(hub.addr, "PUT", &format!("/v1/devices/{plug}/room"), &hub.root, Some(r#"{"room":"kitchen"}"#)).await;
    assert_eq!(moved.body["device"]["room"], "Kitchen");
    assert_eq!(hub.store.layout.lock().unwrap().rooms.len(), 1);

    // Deleting a suggested room takes its devices out for good.
    let deleted = send(hub.addr, "DELETE", "/v1/rooms/kitchen", &hub.root, None).await;
    assert_eq!(deleted.body["devices_unassigned"], 2);
    assert!(hub.rooms().await.is_empty());
    assert_eq!(hub.device("/home/kitchen/pendants").await["room"], Value::Null);
    let reply = send(hub.addr, "DELETE", "/v1/rooms/kitchen", &hub.root, None).await;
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
    let made = send(hub.addr, "POST", "/v1/rooms", &hub.family, Some(r#"{"name":"Garage"}"#)).await;
    assert_eq!(made.status, 201);
    let plug = hub.id_of("/shelly/plug");
    for (method, path, body) in [
        ("POST", "/v1/rooms".to_owned(), Some(r#"{"name":"Den"}"#)),
        ("PATCH", "/v1/rooms/garage".to_owned(), Some(r#"{"name":"Shed"}"#)),
        ("DELETE", "/v1/rooms/garage".to_owned(), None),
        ("PUT", format!("/v1/devices/{plug}/room"), Some(r#"{"room":"garage"}"#)),
        ("PATCH", format!("/v1/devices/{plug}"), Some(r#"{"name":"Kettle"}"#)),
    ] {
        let reply = send(hub.addr, method, &path, &hub.guest, body).await;
        assert_eq!(error(&reply), (403, "not_allowed", None), "{method} {path}");
    }
    // A guest still reads rooms.
    let reply = send(hub.addr, "GET", "/v1/rooms", &hub.guest, None).await;
    assert_eq!(reply.body["rooms"][0]["name"], "Garage");
    assert_eq!(*hub.store.saves.lock().unwrap(), ["/principals/sam"]);
}

#[tokio::test]
async fn without_a_store_rooms_are_listed_and_changes_say_not_available() {
    let hub = start(false).await;
    assert_eq!(hub.rooms().await, [("kitchen".to_owned(), "Kitchen".to_owned(), 1)]);
    let reply = send(hub.addr, "POST", "/v1/rooms", &hub.root, Some(r#"{"name":"Den"}"#)).await;
    assert_eq!(error(&reply), (501, "not_available", None));
}
#[tokio::test]
async fn hue_utf8_room_names_and_room_scenes_flow_through_http_devices_and_rooms() {
    let hub = start(true).await;
    let switch = SchemaName::parse("switch@1").unwrap();
    let name_schema = SchemaName::parse("name@1").unwrap();
    hub.bus
        .schemas()
        .register(totem_core::Schema::new(name_schema.clone(), json!({})).with_retained(true))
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

    for (path, display) in [
        ("/hue/rooms/g-strum", "Gästrum"),
        ("/hue/rooms/g-strum/taklampa", "Taklampa"),
        ("/hue/rooms/g-strum/scenes/dimrad", "Dimrad"),
    ] {
        let thing_id = hub
            .bus
            .paths()
            .register_owned(
                Path::new(path).unwrap(),
                vec![switch.clone(), name_schema.clone()],
                vec![switch.clone()],
                hue_owner.clone(),
            )
            .unwrap();
        let ev = totem_core::Event::fact(
            thing_id,
            Path::new(path).unwrap(),
            name_schema.clone(),
            json!({ "name": display }),
            hue_owner.clone(),
            totem_core::Origin::Adapter,
        );
        hub.bus.emit(ev).unwrap();
    }

    let lamp = hub.device("/hue/rooms/g-strum/taklampa").await;
    assert_eq!(lamp["room"], "Gästrum");
    assert_eq!(lamp["room_id"], "g-strum");
    assert_eq!(lamp["name"], "Taklampa");

    let scene = hub.device("/hue/rooms/g-strum/scenes/dimrad").await;
    assert_eq!(scene["room"], "Gästrum");
    assert_eq!(scene["room_id"], "g-strum");
    assert_eq!(scene["name"], "Dimrad");

    let rooms = hub.rooms().await;
    assert!(
        rooms
            .iter()
            .any(|(id, name, count)| id == "g-strum" && name == "Gästrum" && *count == 3),
        "expected Gästrum with 3 devices in GET /v1/rooms, got {rooms:?}"
    );
    assert!(
        !rooms.iter().any(|(_, name, _)| name == "G Strum"),
        "must not leak ASCII-slug G Strum: {rooms:?}"
    );
}

#[tokio::test]
async fn simultaneous_room_edits_preserve_both_writes_and_reject_duplicates() {
    let hub = start(true).await;
    let create = |name| send(hub.addr, "POST", "/v1/rooms", &hub.family, Some(name));
    let gate = hub.store.gate.get_or_init(SaveGate::default);
    let (a, (b, c), ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            create(r#"{"name":"Study"}"#),
            async {
                gate.saving.notified().await;
                tokio::join!(create(r#"{"name":"Den"}"#), create(r#"{"name":"Study"}"#))
            },
            async {
                // On this current-thread runtime the next handler has submitted its
                // change and yielded before this task resumes.
                gate.queued.notified().await;
                assert_eq!(gate.loads.load(Ordering::SeqCst), 1);
                gate.release.notify_one();
            }
        )
    }).await.expect("room writer stalled");
    assert_eq!((a.status, b.status, c.status), (201, 201, 409));
    let layout = hub.store.load().await.unwrap();
    assert!(layout.room("study").is_some() && layout.room("den").is_some());
}
