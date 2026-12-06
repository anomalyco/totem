//! `totem lock` right after `totem unlock`, and `totem close` right after `totem open`, on a
//! real hub whose lock and garage door take time to move.
//!
//! The device answers a change at once and reports its new state only when it has moved. While
//! it moves, the hub still holds the state from before, so a lock sent just after an unlock
//! looks like it would change nothing. A command to a lock or a garage door is never skipped on
//! what the hub believes: it is always sent, and the device has the last word
//! (`docs/security.md`).

use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule, Event,
    EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind,
    RouteFilter, SafetyClass, SandboxCapability, Schema, SchemaName, SchemaPattern, SubscriberClass,
};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_lock_after_unlock_0123";
const HOME: &str = "/adapters/slow-home";
const LOCK: &str = "/home/hall/front-door";
const GARAGE: &str = "/home/garage/garage-door";
const CONFIRMED: &str = "home.confirmed@1";

fn p(raw: &str) -> Path {
    Path::new(raw).expect("valid test path")
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("valid test schema")
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A device that has finished moving and now reports where it is.
struct Moved {
    path: &'static str,
    schema: &'static str,
    state: Value,
}

/// A lock and a garage door that answer each change at once, and report their new state only
/// when the test lets the motor finish.
struct SlowHome {
    manifest: AdapterManifest,
    received: Arc<Mutex<Vec<(String, Value)>>>,
    ready: watch::Sender<bool>,
    motor: Mutex<Option<mpsc::UnboundedReceiver<Moved>>>,
    to_motor: mpsc::UnboundedSender<Moved>,
}

impl SlowHome {
    fn new() -> (Arc<Self>, watch::Receiver<bool>) {
        let me = PrincipalId::new(HOME).unwrap();
        let own = GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap());
        let bus_grants = [BusAction::Receive, BusAction::Emit]
            .into_iter()
            .map(|action| {
                Grant::new(me.clone(), action, own.clone(), SchemaPattern::Any, GrantEffect::Allow, PrincipalId::root())
            })
            .collect();
        let manifest = AdapterManifest {
            name: "slow-home".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/home"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema("lock@1"), schema("cover@1"), schema(CONFIRMED)],
            schemas_accepted: vec![schema("lock@1"), schema("cover@1")],
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        let (ready, ready_rx) = watch::channel(false);
        let (to_motor, motor) = mpsc::unbounded_channel();
        (
            Arc::new(Self {
                manifest,
                received: Arc::new(Mutex::new(Vec::new())),
                ready,
                motor: Mutex::new(Some(motor)),
                to_motor,
            }),
            ready_rx,
        )
    }

    fn sent_to(&self, path: &str) -> Vec<Value> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|(at, _)| at == path)
            .map(|(_, payload)| payload.clone())
            .collect()
    }
}

/// Where a change leaves the device once it has moved.
fn moved_to(path: &str, payload: &Value) -> Option<Moved> {
    if path == LOCK {
        let locked = payload.get("locked")?.as_bool()?;
        return Some(Moved { path: LOCK, schema: "lock@1", state: json!({ "locked": locked, "state": u8::from(locked) }) });
    }
    let state = match payload.get("action")?.as_str()? {
        "open" => json!({ "position": 1.0, "state": "open" }),
        "close" => json!({ "position": 0.0, "state": "closed" }),
        _ => return None,
    };
    Some(Moved { path: GARAGE, schema: "cover@1", state })
}

#[async_trait]
impl Adapter for SlowHome {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        let mut subs = Vec::new();
        for (path, name, state) in [
            (LOCK, "lock@1", json!({ "locked": true, "state": 1 })),
            (GARAGE, "cover@1", json!({ "position": 0.0, "state": "closed" })),
        ] {
            let thing = ctx.register_thing(p(path), vec![schema(name)], vec![schema(name)])?;
            ctx.emit(Event::fact(thing, p(path), schema(name), state, ctx.principal().clone(), Origin::Adapter))?;
            subs.push(ctx.subscribe(
                RouteFilter::new(GrantTarget::ExactPath(p(path)), SchemaPattern::Exact(schema(name)))
                    .with_retained(false),
                DeliveryClass::Reliable { capacity: 64 },
            ));
        }
        let _ = self.ready.send(true);
        let mut tasks = Vec::new();
        for sub in subs {
            let ctx = ctx.clone();
            let received = Arc::clone(&self.received);
            let motor = self.to_motor.clone();
            tasks.push(tokio::spawn(async move {
                while let Some(delivery) = sub.recv().await {
                    let request = delivery.event;
                    if matches!(request.kind, EventKind::Request { .. }) {
                        received.lock().unwrap().push((request.path.as_str().to_string(), request.payload.clone()));
                        if let Some(moved) = moved_to(request.path.as_str(), &request.payload) {
                            let _ = motor.send(moved);
                        }
                        // Answered at once: the device took the change and starts to move.
                        let _ = ctx.emit(Event::response_to(
                            &request,
                            schema(CONFIRMED),
                            json!({ "applied": true }),
                            ctx.principal().clone(),
                            Origin::Adapter,
                        ));
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }));
        }
        let _ = shutdown.changed().await;
        for task in tasks {
            task.abort();
        }
        Ok(())
    }
}

impl SlowHome {
    /// Lets every motor that is moving finish, in order: each device reports where it ended.
    fn finish_moving(&self, daemon: &RunningDaemon) {
        let mut motor = self.motor.lock().unwrap();
        let motor = motor.as_mut().expect("the motor");
        let bus = daemon.bus();
        let owner = PrincipalId::new(HOME).unwrap();
        while let Ok(moved) = motor.try_recv() {
            let thing = bus.paths().resolve(&p(moved.path)).expect("mounted");
            bus.emit(Event::fact(thing, p(moved.path), schema(moved.schema), moved.state, owner.clone(), Origin::Adapter))
                .expect("the device reports");
        }
    }
}

fn config(dir: &std::path::Path) -> DaemonConfig {
    let dir = dir.display();
    let text = format!(
        r#"
[daemon]
bus_id = "lock-after-unlock"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture config")
}

async fn totem(daemon: &RunningDaemon, home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_totem"))
        .env_remove("TOTEM_URL")
        .env_remove("TOTEM_TOKEN")
        .env_remove("TOTEM_CONFIG")
        .env("HOME", home)
        .current_dir(home)
        .args(["--url", &format!("http://{}", daemon.http_addr()), "--token", ROOT_TOKEN])
        .args(args)
        .output()
        .await
        .expect("totem runs")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn retained(daemon: &RunningDaemon, path: &str, name: &str) -> Value {
    let bus = daemon.bus();
    let thing = bus.paths().resolve(&p(path)).expect("mounted");
    bus.retained_event(thing, &schema(name)).expect("a state").payload
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock_right_after_unlock_and_close_right_after_open_are_sent_while_the_device_moves() {
    let dir = std::env::temp_dir().join(format!("totem-lock-after-unlock-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("the hub starts");
    for (name, safety) in [("lock@1", SafetyClass::Critical), ("cover@1", SafetyClass::Critical)] {
        // The hub may know them already; its own descriptor is the real one.
        let _ = daemon
            .bus()
            .schemas()
            .register(Schema::new(schema(name), json!({ "type": "object" })).with_retained(true).with_safety(safety));
    }
    let _ = daemon.bus().schemas().register(Schema::new(schema(CONFIRMED), json!({ "type": "object" })));
    let (home, mut ready) = SlowHome::new();
    daemon.start_adapter(Arc::clone(&home) as Arc<dyn Adapter>).expect("the home starts");
    while !*ready.borrow() {
        ready.changed().await.expect("the home starts");
    }

    // The lock: unlocked and at once locked again, while the hub still holds "locked".
    let unlocked = totem(&daemon, &scratch.0, &["unlock", "Front Door", "--yes"]).await;
    assert!(unlocked.status.success(), "{}{}", text(&unlocked.stdout), text(&unlocked.stderr));
    assert_eq!(retained(&daemon, LOCK, "lock@1")["locked"], json!(true), "the lock is still moving");
    let locked = totem(&daemon, &scratch.0, &["lock", "Front Door", "--yes"]).await;
    assert!(locked.status.success(), "{}{}", text(&locked.stdout), text(&locked.stderr));
    assert!(!text(&locked.stdout).contains("already"), "{}", text(&locked.stdout));
    assert_eq!(
        home.sent_to(LOCK),
        vec![json!({ "locked": false }), json!({ "locked": true })],
        "the lock was sent to the device"
    );
    home.finish_moving(&daemon);
    assert_eq!(retained(&daemon, LOCK, "lock@1")["locked"], json!(true), "the door ends locked");

    // The garage door: opened and at once closed again, while the hub still holds "closed".
    let opened = totem(&daemon, &scratch.0, &["open", "Garage Door", "--yes"]).await;
    assert!(opened.status.success(), "{}{}", text(&opened.stdout), text(&opened.stderr));
    let closed = totem(&daemon, &scratch.0, &["close", "Garage Door", "--yes"]).await;
    assert!(closed.status.success(), "{}{}", text(&closed.stdout), text(&closed.stderr));
    assert!(!text(&closed.stdout).contains("already"), "{}", text(&closed.stdout));
    assert_eq!(
        home.sent_to(GARAGE),
        vec![json!({ "action": "open" }), json!({ "action": "close" })],
        "the close was sent to the device"
    );
    home.finish_moving(&daemon);
    assert_eq!(retained(&daemon, GARAGE, "cover@1")["state"], json!("closed"), "the door ends closed");

    // A lock that the device itself says is locked is still sent: the device has the last word.
    let again = totem(&daemon, &scratch.0, &["lock", "Front Door", "--yes"]).await;
    assert!(again.status.success(), "{}{}", text(&again.stdout), text(&again.stderr));
    assert_eq!(home.sent_to(LOCK).len(), 3, "every lock is sent");

    daemon.shutdown().await.expect("the hub stops");
}
