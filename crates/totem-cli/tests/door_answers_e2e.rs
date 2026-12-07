//! What `totem` says when a garage door or lock it sent a change to does not confirm it: never
//! "nothing changed", because the door may still be moving; a door's own codes in plain
//! words; and a protected change gets long enough to be confirmed, approval included.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::process::Command;
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use totem_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Home {
    supervisor: Arc<Supervisor>,
    url: String,
    token: String,
    scratch: Scratch,
    /// The deadline each device's last request carried, by path.
    deadlines: Arc<Mutex<BTreeMap<String, u64>>>,
}

impl Drop for Home {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

const OWNER: &str = "/adapters/doors";

fn allow(bus: &EventBus, who: &PrincipalId, action: BusAction) {
    bus.grants()
        .add_grant(Grant::new(
            who.clone(),
            action,
            GrantTarget::PathGlob(PathGlob::new("/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
}

/// Garage doors and a lock whose integration answers each change with one adapter code (or
/// never answers, for the quiet door), and a lamp that does what it is told.
async fn start_home() -> Home {
    let bus = EventBus::new("home");
    bus.grants().set_policy_active(true);
    let root = PrincipalId::root();
    let owner = PrincipalId::new(OWNER).unwrap();
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Approve, BusAction::Request] {
        allow(&bus, &root, action);
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        allow(&bus, &owner, action);
    }
    for family in ["cover@1", "lock@1", "switch@1"] {
        bus.schemas().register(Schema::new(schema(family), json!({})).with_retained(true)).unwrap();
    }
    bus.schemas().register(Schema::new(schema("adapter.error@1"), json!({}))).unwrap();
    let devices = [
        ("/home/garage/garage-door", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/garage/left-garage", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/garage/right-garage", "cover@1", json!({"state": "open", "position": 1.0})),
        ("/home/garage/back-garage", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/garage/shed-garage", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/garage/quiet-garage", "cover@1", json!({"state": "closed", "position": 0.0})),
        ("/home/hall/front-door", "lock@1", json!({"locked": true})),
        ("/home/hall/lamp", "switch@1", json!({"on": false})),
    ];
    for (path, family, state) in devices {
        bus.paths().register_owned(p(path), vec![schema(family)], vec![schema(family)], owner.clone()).unwrap();
        let thing = bus.paths().resolve(&p(path)).unwrap();
        bus.emit(Event::fact(thing, p(path), schema(family), state, owner.clone(), Origin::Adapter)).unwrap();
    }

    let deadlines = Arc::new(Mutex::new(BTreeMap::new()));
    let seen = Arc::clone(&deadlines);
    let requests = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()), SchemaPattern::Any),
        DeliveryClass::Latest { capacity: 64 },
    ));
    let integration_bus = Arc::clone(&bus);
    tokio::spawn(async move {
        while let Some(delivery) = requests.recv().await {
            let event = &delivery.event;
            let EventKind::Request { deadline_ms, .. } = event.kind else {
                continue;
            };
            seen.lock().unwrap().insert(event.path.as_str().to_owned(), deadline_ms);
            let answer = match event.path.as_str() {
                "/home/garage/garage-door" => Some(json!({"code": "confirmation_timeout"})),
                "/home/garage/left-garage" => Some(json!({"code": "obstruction"})),
                "/home/garage/right-garage" => Some(json!({"code": "device_fault", "fault": "closed_timeout"})),
                "/home/garage/back-garage" => Some(json!({"code": "device_not_configured"})),
                "/home/garage/shed-garage" => Some(json!({"code": "door_reversed"})),
                "/home/garage/quiet-garage" => continue,
                "/home/hall/front-door" => Some(json!({"code": "device_timeout"})),
                _ => None,
            };
            if let Some(mut answer) = answer {
                answer["ok"] = json!(false);
                answer["message"] = json!("the integration's own words");
                let _ = integration_bus.emit(Event::response_to(
                    event,
                    schema("adapter.error@1"),
                    answer,
                    owner.clone(),
                    Origin::Adapter,
                ));
                continue;
            }
            let _ = integration_bus.emit(Event::response_to(
                event,
                event.schema.clone(),
                event.payload.clone(),
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });

    let token = bus
        .grants()
        .mint_stream_token(&root, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
        .unwrap()
        .encode_bearer()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(ServerAdapter::with_listener(listener).unwrap());
    let supervisor = Supervisor::new(Arc::clone(&bus));
    supervisor.start_root_adapter(server).unwrap();
    let scratch = std::env::temp_dir().join(format!("totem-cli-doors-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&scratch).unwrap();
    Home { supervisor, url: format!("http://{addr}"), token, scratch: Scratch(scratch), deadlines }
}

impl Home {
    async fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_totem"))
            .env_remove("TOTEM_URL")
            .env_remove("TOTEM_TOKEN")
            .env_remove("TOTEM_CONFIG")
            .env("HOME", &self.scratch.0)
            .current_dir(&self.scratch.0)
            .kill_on_drop(true)
            .args(["--url", &self.url, "--token", &self.token])
            .args(args)
            .output()
            .await
            .unwrap()
    }

    fn deadline(&self, path: &str) -> Option<u64> {
        self.deadlines.lock().unwrap().get(path).copied()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn a_garage_door_that_did_not_confirm_may_still_be_moving_never_nothing_changed() {
    let home = start_home().await;
    for door in ["garage door", "shed garage"] {
        let out = home.run(&["open", door, "--yes"]).await;
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
        let said = text(&out.stderr);
        assert!(!said.contains("nothing changed"), "{said}");
        assert!(said.ends_with("Garage may still be moving. Check it before trying again.\n") || said.ends_with("Door may still be moving. Check it before trying again.\n"), "{said}");
    }
    let out = home.run(&["--json", "open", "garage door", "--yes"]).await;
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["error"]["code"], json!("not_confirmed"), "{answer}");
    assert_eq!(answer["error"]["message"], json!("Garage Door may still be moving. Check it before trying again."));
}

#[tokio::test]
async fn a_lock_that_did_not_confirm_may_still_be_changing() {
    let home = start_home().await;
    let out = home.run(&["unlock", "front door", "--yes"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(text(&out.stderr), "Front Door may still be changing. Check it before trying again.\n");
}

#[tokio::test]
async fn a_door_the_hub_stopped_waiting_for_may_still_be_moving() {
    let home = start_home().await;
    let out = home.run(&["close", "quiet garage", "--yes", "--wait", "1"]).await;
    assert_eq!(out.status.code(), Some(1));
    let said = text(&out.stderr);
    assert_eq!(said, "Quiet Garage may still be moving. Check it before trying again.\n");
}

#[tokio::test]
async fn a_doors_own_codes_are_said_plainly() {
    let home = start_home().await;
    let cases = [
        ("left garage", "open", "Left Garage stopped because something is in the way. Check it before trying again.\n"),
        ("right garage", "close", "Right Garage didn't finish closing. Check it before trying again.\n"),
        (
            "back garage",
            "open",
            "Back Garage isn't fully set up in its maker's app. Finish setting it up there, then check it before trying again.\n",
        ),
    ];
    for (door, verb, sentence) in cases {
        let out = home.run(&[verb, door, "--yes"]).await;
        assert_eq!(out.status.code(), Some(1), "{door}");
        assert_eq!(text(&out.stderr), sentence);
    }
}

#[tokio::test]
async fn a_protected_change_waits_long_enough_for_approval_and_the_door_to_confirm() {
    let home = start_home().await;
    let _ = home.run(&["open", "garage door", "--yes"]).await;
    assert_eq!(home.deadline("/home/garage/garage-door"), Some(totem_protocol::deadlines::approval_and_confirm_ms()));
    let _ = home.run(&["unlock", "front door", "--yes"]).await;
    assert_eq!(home.deadline("/home/hall/front-door"), Some(totem_protocol::deadlines::approval_and_confirm_ms()));
    // Saying how long still wins, and an ordinary device keeps its minute.
    let _ = home.run(&["open", "garage door", "--yes", "--wait", "20"]).await;
    assert_eq!(home.deadline("/home/garage/garage-door"), Some(20_000));
    let _ = home.run(&["on", "lamp"]).await;
    assert_eq!(home.deadline("/home/hall/lamp"), Some(60_000));
}
