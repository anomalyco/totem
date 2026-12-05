//! End-to-end tests for `totem rooms add | rename | remove` and `totem devices move | rename`
//! against a real hub API on an ephemeral port: human output, `--json`, the documented exit
//! codes, the confirmation before removing a room that has devices, and who may change rooms.

use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::process::Command;
use totem_core::{
    BusAction, EventBus, Grant, GrantEffect, GrantTarget, Path, PathGlob, PrincipalId,
    PrincipalKind, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use totem_routines::rooms::HomeLayout;
use totem_server::{RoomsStore, ServerAdapter};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Keeps the layout in memory; only the hub's own token may change it.
#[derive(Default)]
struct MemoryRooms(Mutex<HomeLayout>);

#[async_trait]
impl RoomsStore for MemoryRooms {
    async fn load(&self) -> Result<HomeLayout, String> {
        Ok(self.0.lock().unwrap().clone())
    }

    async fn save(&self, layout: HomeLayout, _by: &PrincipalId) -> Result<(), String> {
        *self.0.lock().unwrap() = layout;
        Ok(())
    }

    async fn may_change(&self, _principal: &PrincipalId) -> bool {
        false
    }
}

struct Home {
    supervisor: Arc<Supervisor>,
    url: String,
    root: String,
    agent: String,
    scratch: Scratch,
}

impl Drop for Home {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

fn allow(bus: &EventBus, who: &PrincipalId, action: BusAction) {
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

fn token(bus: &EventBus, who: &PrincipalId) -> String {
    bus.grants()
        .mint_stream_token(who, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap()
}

async fn start_home() -> Home {
    let bus = EventBus::new("home");
    let root = PrincipalId::root();
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        allow(&bus, &root, action);
    }
    let agent = PrincipalId::new("/agents/helper").unwrap();
    bus.grants()
        .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
    allow(&bus, &agent, BusAction::Receive);
    let switch = SchemaName::parse("switch@1").unwrap();
    for (path, owner) in [
        ("/helpers/guest-mode", "/adapters/helpers"),
        ("/home/kitchen/lamp", "/adapters/demo"),
    ] {
        bus.paths()
            .register_owned(
                Path::new(path).unwrap(),
                vec![switch.clone()],
                vec![switch.clone()],
                PrincipalId::new(owner).unwrap(),
            )
            .unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = ServerAdapter::with_listener(listener)
        .unwrap()
        .with_rooms(Arc::new(MemoryRooms::default()) as Arc<dyn RoomsStore>);
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(Arc::new(server)).unwrap();
    let scratch = std::env::temp_dir().join(format!("totem-cli-rooms-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&scratch).unwrap();
    Home {
        supervisor,
        url,
        root: token(&bus, &root),
        agent: token(&bus, &agent),
        scratch: Scratch(scratch),
    }
}

impl Home {
    async fn run_as(&self, token: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_totem"))
            .env_remove("TOTEM_URL")
            .env_remove("TOTEM_TOKEN")
            .env_remove("TOTEM_CONFIG")
            .env("HOME", &self.scratch.0)
            .current_dir(&self.scratch.0)
            .args(["--url", &self.url, "--token", token])
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .unwrap()
    }

    async fn run(&self, args: &[&str]) -> Output {
        self.run_as(&self.root, args).await
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn said(out: &Output) -> String {
    assert!(out.status.success(), "{}{}", text(&out.stdout), text(&out.stderr));
    text(&out.stdout)
}

fn json_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|err| panic!("not JSON ({err}): {}{}", text(&out.stdout), text(&out.stderr)))
}

#[tokio::test]
async fn an_empty_room_name_never_picks_the_only_room() {
    let home = start_home().await;
    // The hub suggests Kitchen from a device's path; store it as the only room.
    said(&home.run(&["rooms", "rename", "kitchen", "--to", "Kitchen"]).await);
    for name in ["", "   ", "/", "\u{200b}"] {
        for args in [
            vec!["--json", "rooms", "remove", name, "--yes"],
            vec!["--json", "rooms", "rename", name, "--to", "Den"],
            vec!["--json", "devices", "--room", name],
            vec!["--json", "devices", "move", "guest mode", "--to", name],
            vec!["--json", "watch", "--room", name, "--limit", "1"],
        ] {
            let out = home.run(&args).await;
            assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stdout));
            assert_eq!(json_of(&out)["error"]["code"], "empty_name", "{args:?}");
        }
    }
    let rooms = json_of(&home.run(&["--json", "rooms"]).await);
    assert_eq!(rooms["rooms"][0]["name"], "Kitchen", "{rooms}");
    let out = home.run(&["rooms", "remove", ""]).await;
    assert_eq!(text(&out.stderr).trim_end(), "Give the room's name, like Kitchen.");

    // A room name that fits two rooms is asked about the same way everywhere, `watch` too.
    said(&home.run(&["rooms", "add", "Guest"]).await);
    said(&home.run(&["rooms", "add", "Guest", "Room"]).await);
    for args in [
        vec!["--json", "devices", "--room", "gues"],
        vec!["--json", "watch", "--room", "gues", "--limit", "1"],
    ] {
        let out = home.run(&args).await;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(json_of(&out)["error"]["code"], "ambiguous_room", "{args:?}");
    }
}

#[tokio::test]
async fn rooms_are_added_filled_renamed_and_removed_from_the_terminal() {
    let home = start_home().await;

    let rooms = said(&home.run(&["rooms"]).await);
    assert_eq!(rooms, "Room     Devices\nKitchen  1\nNo room  1\n");
    let devices = said(&home.run(&["devices"]).await);
    assert!(devices.contains("No room  Guest Mode"), "{devices}");
    assert!(!devices.contains("Helpers"), "an integration's name is never a room: {devices}");

    assert_eq!(said(&home.run(&["rooms", "add", "Dining", "room"]).await), "Added the room Dining room.\n");
    let taken = home.run(&["--json", "rooms", "add", "KITCHEN"]).await;
    assert_eq!(taken.status.code(), Some(1));
    assert_eq!(json_of(&taken)["error"]["code"], "room_exists");
    let empty = home.run(&["--json", "rooms", "add", " "]).await;
    assert_eq!(empty.status.code(), Some(1));
    assert_eq!(json_of(&empty)["error"]["field"], "name");

    assert_eq!(
        said(&home.run(&["devices", "move", "guest", "mode", "--to", "dining room"]).await),
        "Moved Guest Mode to Dining room.\n"
    );
    let out = json_of(&home.run(&["--json", "devices", "move", "Dining room/Guest Mode", "--no-room"]).await);
    assert_eq!((out["ok"].clone(), out["device"]["room"].clone(), out["device"]["room_source"].clone()), (json!(true), Value::Null, json!("assigned")));
    said(&home.run(&["devices", "move", "guest mode", "--to", "dining-room"]).await);

    assert_eq!(
        said(&home.run(&["rooms", "rename", "dining", "room", "--to", "Study"]).await),
        "Renamed Dining room to Study.\n"
    );
    assert_eq!(
        said(&home.run(&["devices", "rename", "Study/Guest", "Mode", "--to", "Visitors"]).await),
        "Renamed Guest Mode to Visitors.\n"
    );
    let in_study = json_of(&home.run(&["--json", "devices", "--room", "study"]).await);
    assert_eq!(in_study["devices"][0]["name"], "Visitors");
    assert_eq!(in_study["devices"][0]["own_name"], "Guest Mode");

    // A room with devices is removed only when the person says so.
    let asked = home.run(&["rooms", "remove", "study"]).await;
    assert_eq!(asked.status.code(), Some(2));
    assert_eq!(
        text(&asked.stderr).trim_end(),
        "Study has 1 device in it; removing the room puts it in no room. To remove it, run: totem rooms remove \"Study\" --yes"
    );
    assert_eq!(
        said(&home.run(&["rooms", "remove", "study", "--yes"]).await),
        "Removed the room Study. 1 device is now in no room.\n"
    );
    let none = json_of(&home.run(&["--json", "devices", "--room", "No room"]).await);
    assert_eq!(none["devices"].as_array().unwrap().len(), 1, "{none}");

    assert_eq!(
        said(&home.run(&["devices", "rename", "visitors", "--own-name"]).await),
        "Visitors is called Guest Mode again.\n"
    );
    // An empty room goes without asking.
    said(&home.run(&["rooms", "add", "Attic"]).await);
    assert_eq!(said(&home.run(&["rooms", "remove", "attic"]).await), "Removed the room Attic.\n");

    let unknown = home.run(&["--json", "rooms", "rename", "garage", "--to", "Shed"]).await;
    assert_eq!(unknown.status.code(), Some(5));
    assert_eq!(json_of(&unknown)["error"]["code"], "unknown_room");
    let no_device = home.run(&["devices", "move", "sofa", "--to", "kitchen"]).await;
    assert_eq!(no_device.status.code(), Some(5));

    // Agents may read rooms but not change them.
    let refused = home.run_as(&home.agent, &["--json", "rooms", "add", "Garage"]).await;
    assert_eq!(refused.status.code(), Some(4));
    assert_eq!(json_of(&refused)["error"]["code"], "not_allowed");
    assert!(home.run_as(&home.agent, &["rooms"]).await.status.success());

    // A move needs a room or --no-room, not both.
    assert_eq!(home.run(&["devices", "move", "guest mode"]).await.status.code(), Some(2));
    assert_eq!(home.run(&["devices", "move", "guest mode", "--to", "kitchen", "--no-room"]).await.status.code(), Some(2));
}
