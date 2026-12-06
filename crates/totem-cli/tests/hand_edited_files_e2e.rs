//! `totem status` and `totem rooms` say when the hub's rooms file cannot be used (rooms not
//! loaded, every device in no room) and when the hub kept copies of files changed by hand.
//! Before, status read "Running" and rooms read "No rooms yet" while every room had vanished.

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

/// Rooms whose file the hub cannot use: none loaded, the reason said, nothing kept.
#[derive(Default)]
struct MemoryRooms(Mutex<HomeLayout>);

const WHY: &str = "Rooms are not loaded, so every device shows in No room: rooms.toml cannot be used. It is a folder.";
const KEPT: &str = "The hub kept 1 copy of files changed by hand before writing over it: run `totemd check` on the hub to see where";

#[async_trait]
impl RoomsStore for MemoryRooms {
    async fn load(&self) -> Result<HomeLayout, String> {
        Ok(self.0.lock().unwrap().clone())
    }

    async fn save(&self, _layout: HomeLayout, _by: &PrincipalId) -> Result<(), String> {
        Err("could not keep rooms.toml".to_string())
    }

    async fn may_change(&self, _principal: &PrincipalId) -> bool {
        false
    }

    async fn not_loaded(&self) -> Option<String> {
        Some(WHY.to_string())
    }

    async fn notes(&self) -> Vec<String> {
        vec![KEPT.to_string()]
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
    let scratch = std::env::temp_dir().join(format!("totem-cli-files-{}", uuid::Uuid::now_v7()));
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
async fn status_says_the_rooms_are_not_loaded_and_names_kept_copies() {
    let home = start_home().await;
    let out = said(&home.run(&["status"]).await);
    assert!(out.contains("Running, something needs attention"), "{out}");
    assert!(out.contains(WHY), "{out}");
    assert!(out.contains(KEPT), "{out}");
    let json = json_of(&home.run(&["--json", "status"]).await);
    assert_eq!(json["status"], "degraded", "{json}");
    assert_eq!(json["files"][0], WHY, "{json}");
}

#[tokio::test]
async fn rooms_says_why_none_are_loaded() {
    let home = start_home().await;
    let out = said(&home.run(&["rooms"]).await);
    assert!(out.contains(WHY), "{out}");
    assert!(!out.contains("No rooms yet"), "{out}");
    let _ = (json!({}), &home.agent);
}
