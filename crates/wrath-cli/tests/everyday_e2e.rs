//! End-to-end tests for the everyday `wrath` commands against a real hub API on an
//! ephemeral port: device names, control, the documented exit codes and JSON errors, finding
//! the hub's own address and token with zero flags, and a change that needs approval.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpSocket};
use tokio::process::Command;
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, SafetyClass, Schema,
    SchemaName, SchemaPattern, SubscriberClass, Supervisor,
};
use wrath_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn wrath_bin() -> &'static str {
    env!("CARGO_BIN_EXE_wrath")
}

/// A scratch folder used as `$HOME` and the working directory, so the test never finds a
/// real hub configuration on the machine running it.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("wrath-cli-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Home {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    addr: SocketAddr,
    url: String,
    root_token: String,
    scratch: Scratch,
}

impl Drop for Home {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

const OWNER: &str = "/adapters/demo";
const AGENT: &str = "/agents/helper";

fn allow(bus: &EventBus, who: &PrincipalId, action: BusAction, glob: &str) {
    bus.grants()
        .add_grant(Grant::new(
            who.clone(),
            action,
            GrantTarget::PathGlob(PathGlob::new(glob).unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
}

/// A small home: two lamps that share a name, a ceiling lamp, a front door lock and a heater
/// that cannot be reached, all owned by a demo integration that answers every request and
/// reports the new state, except the heater's: for it the integration answers that the device
/// did not answer.
async fn start_home() -> Home {
    let bus = EventBus::new("home");
    bus.grants().set_policy_active(true);
    let root = PrincipalId::root();
    let owner = PrincipalId::new(OWNER).unwrap();
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Approve, BusAction::Request] {
        allow(&bus, &root, action, "/**");
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        allow(&bus, &owner, action, "/**");
    }
    bus.schemas()
        .register(Schema::new(schema("switch@1"), json!({})).with_retained(true))
        .unwrap();
    bus.schemas()
        .register(Schema::new(schema("lock@1"), json!({})).with_retained(true))
        .unwrap();
    bus.schemas().register(Schema::new(schema("adapter.error@1"), json!({}))).unwrap();
    for (path, family) in [
        ("/home/garage/heater", "switch@1"),
        ("/home/living-room/ceiling-lamp", "switch@1"),
        ("/home/bedroom/lamp", "switch@1"),
        ("/home/patio/lamp", "switch@1"),
        ("/home/hall/front-door", "lock@1"),
    ] {
        bus.paths()
            .register_owned(p(path), vec![schema(family)], vec![schema(family)], owner.clone())
            .unwrap();
        let thing = bus.paths().resolve(&p(path)).unwrap();
        let state = if family == "lock@1" {
            json!({"locked": true})
        } else {
            json!({"on": false})
        };
        bus.emit(Event::fact(thing, p(path), schema(family), state, owner.clone(), Origin::Adapter))
            .unwrap();
    }

    // The integration: answer each request and report the device's new state.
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
            if !matches!(event.kind, EventKind::Request { .. }) {
                continue;
            }
            if event.path.as_str() == "/home/garage/heater" {
                let _ = integration_bus.emit(Event::response_to(
                    event,
                    schema("adapter.error@1"),
                    json!({"ok": false, "code": "http_transport", "message": "http transport error: error sending request"}),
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
            let _ = integration_bus.emit(Event::fact(
                event.thing_id,
                event.path.clone(),
                event.schema.clone(),
                event.payload.clone(),
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });

    let root_token = bus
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
    // The routines engine: it toggles devices, one toggle at a time per device.
    let engine = Arc::new(
        wrath_adapter_flow::FlowEngineAdapter::new(
            wrath_adapter_flow::FlowEngineConfig::new()
                .with_manager(PrincipalId::root())
                .with_flow_access(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any),
        )
        .unwrap(),
    );
    // As the hub does: what the engine does because someone asked, it does as them.
    supervisor.bus().grants().allow_acting_for_callers(PrincipalId::new("/adapters/flow").unwrap());
    supervisor.start_root_adapter(Arc::clone(&engine) as Arc<dyn wrath_core::Adapter>).unwrap();
    engine.wait_ready().await.unwrap();
    let url = format!("http://{addr}");
    Home {
        bus,
        supervisor,
        addr,
        url,
        root_token,
        scratch: Scratch::new(),
    }
}

impl Home {
    /// `wrath` with no address, token or hub configuration from the environment.
    fn bare(&self) -> Command {
        let mut command = Command::new(wrath_bin());
        command
            .env_remove("WRATH_URL")
            .env_remove("WRATH_TOKEN")
            .env_remove("WRATH_ROOT_TOKEN")
            .env_remove("WRATH_CONFIG")
            .env("HOME", &self.scratch.0)
            .current_dir(&self.scratch.0)
            .kill_on_drop(true);
        command
    }

    fn wrath_as(&self, token: &str) -> Command {
        let mut command = self.bare();
        command.args(["--url", &self.url, "--token", token]);
        command
    }

    fn wrath(&self) -> Command {
        self.wrath_as(&self.root_token)
    }

    /// A person who may watch everything but is refused every change.
    fn watcher_token(&self) -> String {
        let watcher = PrincipalId::new("/principals/watcher").unwrap();
        self.bus
            .grants()
            .register_principal(watcher.clone(), PrincipalKind::Human, SubscriberClass::Standard);
        allow(&self.bus, &watcher, BusAction::Receive, "/**");
        self.bus
            .grants()
            .add_grant(Grant::new(
                watcher.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Any,
                GrantEffect::Deny,
                PrincipalId::root(),
            ))
            .unwrap();
        self.bus
            .grants()
            .mint_stream_token(&watcher, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
            .unwrap()
            .encode_bearer()
            .unwrap()
    }

    fn agent_token(&self) -> String {
        let agent = PrincipalId::new(AGENT).unwrap();
        self.bus
            .grants()
            .register_principal(agent.clone(), PrincipalKind::LlmAgent, SubscriberClass::Agent);
        allow(&self.bus, &agent, BusAction::Receive, "/**");
        let door = self.bus.paths().resolve(&p("/home/hall/front-door")).unwrap();
        self.bus
            .grants()
            .add_grant(Grant::new(
                agent.clone(),
                BusAction::Request,
                GrantTarget::Thing(door),
                SchemaPattern::Exact(schema("lock@1")),
                GrantEffect::Ask,
                PrincipalId::root(),
            ))
            .unwrap();
        self.bus
            .grants()
            .mint_stream_token(&agent, GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 600)
            .unwrap()
            .encode_bearer()
            .unwrap()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn json_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|err| panic!("not JSON ({err}): {}{}", text(&out.stdout), text(&out.stderr)))
}

async fn run(mut command: Command, args: &[&str]) -> Output {
    command.args(args).output().await.unwrap()
}

#[tokio::test]
async fn history_resolves_a_device_and_prints_the_hubs_numeric_buckets() {
    use axum::{routing::{get, post}, Json, Router};

    let home = start_home().await;
    let devices = json_of(&run(home.wrath(), &["devices", "--json"]).await);
    let id = &devices["devices"].as_array().unwrap().iter()
        .find(|d| d["room"] == "Bedroom").unwrap()["id"];
    let from = "2026-11-01T00:00:00Z";
    let to = "2026-11-02T00:00:00Z";
    let request = json!({"device_id": id, "bucket": "1d", "from": from, "to": to, "metric": "kwh"});
    let response = json!({
        "device_id": id, "path": "/home/bedroom/lamp", "bucket": "1d", "from": from, "to": to,
        "truncated": true, "series": [{"schema_name":"energy@1", "metric":"kwh", "buckets":[{
            "start":from, "end":to, "count":3, "min":1.0, "max":3.5, "mean":2.25, "delta":2.5
        }]}]
    });
    let reply = response.clone();
    let app = Router::new()
        .route("/v1/devices", get(move || async move { Json(devices) }))
        .route("/v1/statistics", post(move |Json(body): Json<Value>| async move {
            if body["bucket"] == "1h" {
                assert_eq!(body, json!({"device_id": request["device_id"], "bucket": "1h"}));
                return Json(json!({
                    "device_id": request["device_id"], "path": reply["path"], "bucket": "1h",
                    "from": from, "to": to, "series": [], "truncated": false
                }));
            }
            assert_eq!(body, request);
            Json(reply)
        }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut args = vec!["--url", &url, "--token", "fixture", "history", "bedroom/lamp",
        "--bucket", "1d", "--from", from, "--to", to, "--metric", "kwh"];
    let table = run(home.bare(), &args).await;
    assert!(table.status.success(), "{}", text(&table.stderr));
    let shown = text(&table.stdout);
    for word in ["kwh", "2026-11-01", "Min", "Max", "Mean", "Delta", "2.25", "2.5", "older"] {
        assert!(shown.contains(word), "{shown}");
    }
    args.push("--json");
    assert_eq!(json_of(&run(home.bare(), &args).await), response);
    let empty = run(home.bare(), &["--url", &url, "--token", "fixture", "history", "Bedroom"]).await;
    assert!(text(&empty.stdout).contains("No recorded readings"), "{}", text(&empty.stderr));
    let ambiguous = run(home.wrath(), &["history", "Lamp"]).await;
    assert!(text(&ambiguous.stderr).contains("Bedroom/Lamp"));
}

#[tokio::test]
async fn offline_devices_filter_and_show_up_in_status_alongside_energy() {
    let home = start_home().await;
    let owner = PrincipalId::new(OWNER).unwrap();
    for family in ["availability@1", "brightness@1", "energy.summary@1"] {
        home.bus.schemas().register(Schema::new(schema(family), json!({})).with_retained(true)).unwrap();
    }
    for name in ["Desk", "Floor", "Wall", "Mirror", "Pendant", "Table"] {
        let path = p(&format!("/home/bedroom/{}", name.to_lowercase()));
        let id = home.bus.paths().register_owned(path.clone(),
            vec![schema("brightness@1"), schema("availability@1")], vec![schema("brightness@1")], owner.clone()).unwrap();
        for (family, payload) in [("brightness@1", json!({"level": 0.7})), ("availability@1", json!({"status":"down"}))] {
            home.bus.emit(Event::fact(id, path.clone(), schema(family), payload, owner.clone(), Origin::Adapter)).unwrap();
        }
    }
    let path = p("/home/hall/energy");
    let id = home.bus.paths().register_owned(path.clone(), vec![schema("energy.summary@1")], vec![], owner.clone()).unwrap();
    home.bus.emit(Event::fact(id, path, schema("energy.summary@1"), json!({"grid_import_kwh": 12.3}), owner, Origin::Adapter)).unwrap();

    let list = run(home.wrath(), &["devices", "--unavailable"]).await;
    let shown = text(&list.stdout);
    assert_eq!(shown.matches("Offline").count(), 6, "{shown}");
    assert!(!shown.contains("Lamp"));
    let filtered = json_of(&run(home.wrath(), &["devices", "--room", "Bedroom",
        "--kind", "light", "--match", "/BEDroom/de", "--unavailable", "--json"]).await);
    assert_eq!(filtered["devices"].as_array().unwrap().len(), 1, "{filtered}");
    let desk = &filtered["devices"][0];
    assert_eq!(desk["name"], "Desk");
    assert_eq!(desk["available"], false);
    assert!(desk["not_answering_since_ms"].is_null());
    let card = text(&run(home.wrath(), &["devices", "show", "Desk"]).await.stdout);
    for word in ["Desk", "Bedroom", "light", "/home/bedroom/desk", "Offline", "brightness@1", "demo"] {
        assert!(card.contains(word), "{card}");
    }
    assert_eq!(json_of(&run(home.wrath(), &["devices", "show", "Bedroom/Desk", "--json"]).await), *desk);
    let locks = text(&run(home.wrath(), &["devices", "--kind", "lock", "--match", "hALL"]).await.stdout);
    assert!(locks.contains("Front Door") && !locks.contains("Energy"), "{locks}");
    let status = text(&run(home.wrath(), &["status"]).await.stdout);
    assert!(status.lines().any(|line| line.starts_with("Not answering") && line.contains("Desk") && line.contains("+1 more")), "{status}");
    assert!(status.lines().any(|line| line.starts_with("Energy") && line.contains("12.3 kWh")), "{status}");
}

#[tokio::test]
async fn routine_show_describes_the_saved_trigger_and_actions_without_running_them() {
    let home = start_home().await;
    let save = run(home.wrath(), &["routines", "add", "At 10:30 pm, turn on the ceiling lamp only if Front Door is locked",
        "--name", "Late light", "--yes"]).await;
    assert!(save.status.success(), "{}", text(&save.stderr));
    let card = text(&run(home.wrath(), &["routines", "show", "late", "light"]).await.stdout);
    for word in ["Late light", "Enabled", "Last run", "Trigger", "10:30", "Conditions", "Front Door is locked", "Actions", "Ceiling Lamp"] {
        assert!(card.contains(word), "{card}");
    }
    let detail = json_of(&run(home.wrath(), &["routines", "show", "Late light", "--json"]).await);
    assert_eq!(detail["enabled"], true);
    assert_eq!(detail["emit_actions"][0]["target_path"], "/home/living-room/ceiling-lamp");
    let id = home.bus.paths().resolve(&p("/home/living-room/ceiling-lamp")).unwrap();
    assert_eq!(home.bus.retained_event(id, &schema("switch@1")).unwrap().payload["on"], false);
}

#[tokio::test]
async fn devices_are_listed_and_controlled_by_the_names_the_app_uses() {
    let home = start_home().await;

    let table = run(home.wrath(), &["devices"]).await;
    assert!(table.status.success(), "{}", text(&table.stderr));
    let shown = text(&table.stdout);
    assert!(shown.starts_with("Room"), "{shown}");
    assert!(shown.contains("Living Room  Ceiling Lamp"), "{shown}");
    assert!(!shown.contains("/home/"), "no technical paths in the table: {shown}");

    let listed = json_of(&run(home.wrath(), &["--json", "devices"]).await);
    assert_eq!(listed["devices"].as_array().unwrap().len(), 5, "{listed}");
    let in_room = json_of(&run(home.wrath(), &["--json", "devices", "--room", "patio"]).await);
    assert_eq!(in_room["devices"].as_array().unwrap().len(), 1, "{in_room}");

    let rooms = run(home.wrath(), &["rooms"]).await;
    assert!(text(&rooms.stdout).contains("Living Room"), "{}", text(&rooms.stdout));

    // Case-insensitive name, then Room/Name, then a toggle the hub decides.
    let on = run(home.wrath(), &["on", "ceiling", "LAMP"]).await;
    assert!(on.status.success(), "{}", text(&on.stderr));
    assert_eq!(text(&on.stdout), "Ceiling Lamp is on\n");
    let off = run(home.wrath(), &["--json", "off", "Bedroom/Lamp"]).await;
    let off = json_of(&off);
    assert_eq!(off["ok"], json!(true));
    assert_eq!(off["device"]["room"], json!("Bedroom"));
    let toggled = run(home.wrath(), &["toggle", "patio lamp"]).await;
    assert_eq!(text(&toggled.stdout), "Lamp is on\n", "{}", text(&toggled.stderr));

    // A device that did not do it is never reported as done.
    let unreachable = run(home.wrath(), &["on", "heater"]).await;
    assert_eq!(unreachable.status.code(), Some(1), "{}", text(&unreachable.stdout));
    assert_eq!(text(&unreachable.stdout), "");
    assert_eq!(
        text(&unreachable.stderr),
        "Heater didn't answer, so nothing changed. Check that it is powered and on the network, then try again.\n"
    );
    let as_json = run(home.wrath(), &["--json", "off", "heater"]).await;
    assert_eq!(as_json.status.code(), Some(1));
    assert_eq!(json_of(&as_json)["error"]["code"], json!("device_unreachable"));

    // A device that can't do it says what it can. The command was typed right, so it is a
    // failure (1), not a usage mistake (2).
    let wrong = run(home.wrath(), &["set", "front door", "brightness", "40"]).await;
    assert_eq!(wrong.status.code(), Some(1));
    assert!(text(&wrong.stderr).contains("It can: lock, unlock"), "{}", text(&wrong.stderr));

    // A setting left out is said in words, with the command that works, never the parser's own
    // "3 values required".
    let no_setting = run(home.wrath(), &["set", "ceiling lamp", "40"]).await;
    assert_eq!(no_setting.status.code(), Some(2));
    let said = text(&no_setting.stderr);
    assert!(said.contains("wrath set \"ceiling lamp\" brightness 40"), "{said}");
    assert!(!said.contains("values required"), "{said}");
}

#[tokio::test]
async fn a_refused_or_unanswered_change_is_never_done_and_never_exits_0() {
    let home = start_home().await;

    // The device did not answer: wrath dev request prints the answer and exits 1.
    let args = ["dev", "request", "--path", "/home/garage/heater", "--schema", "switch@1", "--payload", r#"{"on":true}"#];
    let raw = run(home.wrath(), &args).await;
    assert_eq!(raw.status.code(), Some(1), "{}{}", text(&raw.stdout), text(&raw.stderr));
    assert!(text(&raw.stderr).contains("didn't answer"), "{}", text(&raw.stderr));
    let mut json_args = vec!["--json"];
    json_args.extend(args);
    let raw_json = run(home.wrath(), &json_args).await;
    assert_eq!(raw_json.status.code(), Some(1));
    let document = json_of(&raw_json);
    assert_eq!(document["ok"], json!(false), "{document}");
    assert_eq!(document["error"]["code"], json!("device_unreachable"), "{document}");

    // A change this access may not make is refused with exit 4, never shown as done.
    let watcher = home.watcher_token();
    let denied = run(home.wrath_as(&watcher), &["unlock", "front door", "--yes"]).await;
    assert_eq!(denied.status.code(), Some(4), "{}{}", text(&denied.stdout), text(&denied.stderr));
    assert_eq!(text(&denied.stdout), "");
    let denied_raw = run(
        home.wrath_as(&watcher),
        &["--json", "dev", "request", "--path", "/home/hall/front-door", "--schema", "lock@1", "--payload", r#"{"locked":false}"#],
    )
    .await;
    assert_eq!(denied_raw.status.code(), Some(4), "{}", text(&denied_raw.stdout));
    let said = json_of(&denied_raw);
    assert_eq!(said["error"]["code"], json!("not_allowed"), "{said}");
    let message = said["error"]["message"].as_str().unwrap();
    assert!(!message.contains("grant") && !message.contains("principal"), "{message}");
}

#[tokio::test]
async fn garage_control_only_offers_devices_that_can_do_it() {
    let home = start_home().await;
    let owner = PrincipalId::new(OWNER).unwrap();
    for family in ["cover@1", "occupancy@1", "brightness@1"] {
        home.bus.schemas().register(Schema::new(schema(family), json!({}))).unwrap();
    }
    let mount = |name: &str, family: &str| {
        let path = p(&format!("/home/garage/{name}"));
        let commands = if family == "occupancy@1" { vec![] } else { vec![schema(family)] };
        home.bus.paths().register_owned(path, vec![schema(family)], commands, owner.clone()).unwrap()
    };
    mount("garage-occupancy", "occupancy@1");
    mount("garage-overheads", "brightness@1");
    let door = mount("garage-door", "cover@1");
    let confirm = run(home.wrath(), &["close", "Garage"]).await;
    assert!(text(&confirm.stderr).contains("--yes"), "{}", text(&confirm.stderr));
    let sent = json_of(&run(home.wrath(), &["--json", "close", "Garage", "--yes"]).await);
    assert_eq!(sent["device"]["id"], json!(door.id), "{sent}");

    mount("second-door", "cover@1");
    let both = run(home.wrath(), &["close", "Garage", "--yes"]).await;
    assert_eq!(both.status.code(), Some(2));
    let said = text(&both.stderr);
    assert!(said.contains("Garage/Garage Door") && said.contains("Garage/Second Door"), "{said}");
    for other in ["Overheads", "Occupancy", "Heater"] {
        assert!(!said.contains(other), "{said}");
    }
    let none = run(home.wrath(), &["lock", "Garage", "--yes"]).await;
    assert_eq!(none.status.code(), Some(1));
    assert!(text(&none.stderr).contains("None of the matching devices can be locked"));
    let exact = run(home.wrath(), &["close", "Garage/Garage Overheads", "--yes"]).await;
    assert!(text(&exact.stderr).contains("Garage Overheads can't close"));
}

#[tokio::test]
async fn device_list_and_help_explain_confirmation_before_a_change() {
    let home = start_home().await;
    let cover = schema("cover@1");
    home.bus.schemas().register(
        Schema::new(cover.clone(), json!({})).with_safety(SafetyClass::Critical),
    ).unwrap();
    for path in ["/home/garage/garage-door", "/home/hall/blinds"] {
        let id = home.bus.paths().register_owned(
            p(path), vec![cover.clone()], vec![cover.clone()], PrincipalId::new(OWNER).unwrap(),
        ).unwrap();
        for action in [BusAction::Receive, BusAction::Request] {
            home.bus.grants().add_grant(Grant::new(
                PrincipalId::root(), action, GrantTarget::Thing(id), SchemaPattern::Any,
                GrantEffect::Allow, PrincipalId::root(),
            )).unwrap();
        }
    }
    let heater = home.bus.paths().resolve(&p("/home/garage/heater")).unwrap();
    home.bus.protect_load(heater, true).unwrap();
    let list = json_of(&run(home.wrath(), &["devices", "--json"]).await);
    let devices = list["devices"].as_array().unwrap();
    for (name, expected) in [
        ("Garage Door", true), ("Front Door", true), ("Blinds", true),
        ("Ceiling Lamp", false), ("Heater", true),
    ] {
        let row = devices.iter().find(|d| d["name"] == name)
            .unwrap_or_else(|| panic!("missing {name}: {devices:?}"));
        assert_eq!(row["requires_confirmation"], expected, "{name}");
    }
    for args in [["off", "Heater"], ["open", "Blinds"]] {
        let change = run(home.wrath(), &args).await;
        assert!(text(&change.stderr).contains("--yes"), "{}", text(&change.stderr));
    }
    for verb in ["open", "close", "lock", "unlock"] {
        let help = text(&run(home.bare(), &[verb, "--help"]).await.stdout);
        for word in ["--yes", "lock", "door", "cover", "valve", "protected load"] {
            assert!(help.contains(word), "{help}");
        }
    }
}

#[tokio::test]
async fn ambiguous_and_unknown_names_and_every_failure_have_their_exit_code() {
    let home = start_home().await;

    let ambiguous = run(home.wrath(), &["on", "lamp"]).await;
    assert_eq!(ambiguous.status.code(), Some(2));
    let said = text(&ambiguous.stderr);
    assert!(said.contains("Bedroom/Lamp") && said.contains("Patio/Lamp"), "{said}");

    let unknown = run(home.wrath(), &["--json", "on", "sofa"]).await;
    assert_eq!(unknown.status.code(), Some(5));
    let error = json_of(&unknown);
    assert_eq!(error["error"]["code"], json!("unknown_device"));
    assert_eq!(error.as_object().unwrap().len(), 1);

    let suggestion = run(home.wrath(), &["on", "celing lamp"]).await;
    assert!(text(&suggestion.stderr).contains("Did you mean Living Room/Ceiling Lamp?"));

    // Reserve the port without listening so both CLI calls get connection refused.
    let closed = TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let dead = format!("http://{}", closed.local_addr().unwrap());
    let unreachable = run(home.bare(), &["--url", &dead, "--token", "x", "status"]).await;
    assert_eq!(unreachable.status.code(), Some(3));
    let said = text(&unreachable.stderr);
    assert!(said.starts_with(&format!("Can't reach the hub at {dead}. Is wrathd running?")), "{said}");
    assert!(said.contains("Connection refused"), "{said}");
    let unreachable_json = run(home.bare(), &["--json", "--url", &dead, "--token", "x", "devices"]).await;
    assert_eq!(json_of(&unreachable_json)["error"]["code"], json!("hub_unreachable"));

    // A wrong token, and no token at all.
    let wrong = run(home.wrath_as("wrath_cap_not-a-real-token"), &["devices"]).await;
    assert_eq!(wrong.status.code(), Some(4));
    assert!(text(&wrong.stderr).contains("did not accept this access token"), "{}", text(&wrong.stderr));
    let missing = run(home.bare(), &["--url", &home.url, "devices"]).await;
    assert_eq!(missing.status.code(), Some(4));
    assert!(text(&missing.stderr).starts_with("Not signed in"), "{}", text(&missing.stderr));

    // A usage mistake exits 2, and as JSON when asked.
    let usage = run(home.wrath(), &["--json", "arm", "sideways"]).await;
    assert_eq!(usage.status.code(), Some(2));
    assert_eq!(json_of(&usage)["error"]["code"], json!("usage"));

    // Nothing anywhere is Debug-formatted.
    for out in [&ambiguous, &unknown, &unreachable, &wrong, &missing] {
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(!all.contains("Error {") && !all.contains("kind:") && !all.contains("Some("), "{all}");
    }
}

#[tokio::test]
async fn zero_flags_find_the_hubs_address_and_token_like_wrathd_does() {
    let home = start_home().await;
    let data_dir = home.scratch.0.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(data_dir.join("access-token"), &home.root_token).unwrap();
    let template = wrath_daemon::DaemonConfig::default_template(&data_dir.to_string_lossy())
        .replace("127.0.0.1:8787", &home.addr.to_string());
    let config_dir = home.scratch.0.join(".config").join("wrath");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(config_dir.join("wrath.toml"), template).unwrap();

    // `~/.config/wrath/wrath.toml`, exactly where `wrathd` looks.
    let status = run(home.bare(), &["--json", "status"]).await;
    assert!(status.status.success(), "{}{}", text(&status.stdout), text(&status.stderr));
    let status = json_of(&status);
    assert_eq!(status["hub"]["name"], json!("Wrath"));
    assert_eq!(status["hub"]["address"], json!(home.url));
    assert_eq!(status["devices"], json!(5));
    assert_eq!(status["approvals"], json!(0));

    let human = run(home.bare(), &["status"]).await;
    let said = text(&human.stdout);
    assert!(said.contains("Hub           Wrath"), "{said}");
    assert!(said.contains("5 devices in 5 rooms"), "{said}");
}

#[tokio::test]
async fn sibling_environment_supplies_a_local_token_after_flags_and_process_variables() {
    let home = start_home().await;
    let dir = home.scratch.0.join(".config/wrath");
    std::fs::create_dir_all(&dir).unwrap();
    let config = format!("[daemon]\nbind_addr = \"{}\"\ndata_dir = \"data\"\n", home.addr);
    std::fs::write(dir.join("wrath.toml"), &config).unwrap();
    let file = dir.join("wrath.env");
    std::fs::write(&file, format!("export WRATH_ROOT_TOKEN='{}'\n", home.root_token)).unwrap();
    let listed = run(home.bare(), &["devices"]).await;
    assert!(listed.status.success());
    assert!(!text(&listed.stderr).contains(&home.root_token));
    std::fs::write(dir.join("wrath.toml"), format!("{config}root_token = \"${{WRATH_ROOT_TOKEN}}\"\n")).unwrap();
    assert!(run(home.bare(), &["devices"]).await.status.success());

    std::fs::write(&file, "WRATH_TOKEN=wrong\nWRATH_ROOT_TOKEN=wrong\n").unwrap();
    for key in ["WRATH_TOKEN", "WRATH_ROOT_TOKEN"] {
        let mut command = home.bare();
        command.env(key, &home.root_token);
        assert!(run(command, &["devices"]).await.status.success(), "{key}");
    }
    let mut command = home.bare();
    command.env("WRATH_TOKEN", "wrong").env("WRATH_ROOT_TOKEN", "wrong");
    assert!(run(command, &["--token", &home.root_token, "devices"]).await.status.success());
}

#[tokio::test]
async fn a_change_that_needs_approval_says_so_and_completes_once_allowed() {
    let home = start_home().await;
    let agent = home.agent_token();

    let mut asking = home
        .wrath_as(&agent)
        .args(["unlock", "front", "door", "--wait", "20", "--yes"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut hint = String::new();
    let mut stderr = BufReader::new(asking.stderr.take().unwrap());
    tokio::time::timeout(Duration::from_secs(10), stderr.read_line(&mut hint))
        .await
        .expect("the approval hint arrives")
        .unwrap();
    assert!(hint.starts_with("Unlocking Front Door needs your approval."), "{hint}");
    assert!(hint.contains("wrath approvals allow "), "{hint}");

    // The owner sees exactly what would change, and can allow it by its short id.
    let listed = json_of(&run(home.wrath(), &["--json", "approvals"]).await);
    let approval = &listed["approvals"][0];
    assert_eq!(approval["change"], json!("Unlock"), "{listed}");
    assert_eq!(approval["device_name"], json!("Front Door"));
    let table = text(&run(home.wrath(), &["approvals"]).await.stdout);
    assert!(table.contains("Unlock"), "{table}");
    let short: String = approval["id"].as_str().unwrap().chars().take(8).collect();

    let allowed = run(home.wrath(), &["approvals", "allow", &short]).await;
    assert!(allowed.status.success(), "{}", text(&allowed.stderr));
    assert_eq!(text(&allowed.stdout), "Allowed: Unlock on Front Door, requested by Helper\n");

    let finished = tokio::time::timeout(Duration::from_secs(10), asking.wait_with_output())
        .await
        .expect("the request finishes once allowed")
        .unwrap();
    assert!(finished.status.success(), "{}", text(&finished.stderr));
    assert_eq!(text(&finished.stdout), "Front Door is unlocked\n");

    let after = json_of(&run(home.wrath(), &["--json", "approvals"]).await);
    assert_eq!(after["approvals"], json!([]));
}

#[tokio::test]
async fn completions_are_printed_for_each_shell() {
    let home = start_home().await;
    for shell in ["bash", "zsh", "fish"] {
        let out = run(home.bare(), &["completions", shell]).await;
        assert!(out.status.success(), "{shell}");
        assert!(text(&out.stdout).contains("wrath"), "{shell}");
    }
}

#[tokio::test]
async fn a_lock_change_is_confirmed_first_a_script_says_yes_and_one_the_hub_thinks_made_is_still_sent() {
    let home = start_home().await;

    // Nobody at a terminal, no --yes: nothing is sent, and the message says how to send it.
    let unconfirmed = run(home.wrath(), &["unlock", "front door"]).await;
    assert_eq!(unconfirmed.status.code(), Some(2), "{}", text(&unconfirmed.stderr));
    assert!(text(&unconfirmed.stderr).contains("--yes"), "{}", text(&unconfirmed.stderr));
    let listed = run(home.wrath(), &["--json", "devices"]).await;
    assert!(text(&listed.stdout).contains("\"locked\":true") || text(&listed.stdout).contains("\"locked\": true"));

    let sent = run(home.wrath(), &["unlock", "front door", "--yes"]).await;
    assert!(sent.status.success(), "{}", text(&sent.stderr));
    assert_eq!(text(&sent.stdout), "Front Door is unlocked\n");

    // Unlocking a door the hub holds as unlocked is still confirmed first and sent: the hub's
    // state may be stale, and the device has the last word.
    let again = run(home.wrath(), &["unlock", "front door"]).await;
    assert_eq!(again.status.code(), Some(2), "{}", text(&again.stderr));
    assert!(text(&again.stderr).contains("--yes"), "{}", text(&again.stderr));
    let sent_again = run(home.wrath(), &["unlock", "front door", "--yes"]).await;
    assert!(sent_again.status.success(), "{}", text(&sent_again.stderr));
    assert_eq!(text(&sent_again.stdout), "Front Door is unlocked\n");
}

#[tokio::test]
async fn declarative_scene_sets_devices_and_rooms_only_on_activation() {
    let home = start_home().await;
    let brightness = schema("brightness@1");
    home.bus.schemas().register(Schema::new(brightness.clone(), json!({})).with_retained(true)).unwrap();
    let mut lamps = Vec::new();
    for path in ["/home/bedroom/ceiling", "/home/bedroom/desk"] {
        let id = home.bus.paths().register_owned(
            p(path), vec![brightness.clone()], vec![brightness.clone()], PrincipalId::new(OWNER).unwrap(),
        ).unwrap();
        lamps.push(id);
    }
    let save = run(home.wrath(), &[
        "--json", "scenes", "save", "Good Night", "--set", "Ceiling Lamp=on",
        "--set", "Bedroom=brightness:10",
    ]).await;
    assert!(save.status.success(), "{}", text(&save.stderr));
    assert_eq!(json_of(&save)["devices"], 3);
    let card = text(&run(home.wrath(), &["scenes", "show", "good", "night"]).await.stdout);
    for word in ["Good Night", "Ceiling Lamp", "Desk", "10%"] {
        assert!(card.contains(word), "{card}");
    }
    let detail = json_of(&run(home.wrath(), &["scenes", "show", "Good Night", "--json"]).await);
    assert_eq!(detail["entries"].as_array().unwrap().len(), 3);
    assert!(home.bus.retained_event(lamps[0], &brightness).is_none());
    let activate = run(home.wrath(), &["scenes", "activate", "Good Night"]).await;
    assert!(activate.status.success(), "{}", text(&activate.stderr));
    for id in lamps {
        assert_eq!(home.bus.retained_event(id, &brightness).unwrap().payload, json!({"level": 0.1}));
    }
    let ceiling = home.bus.paths().resolve(&p("/home/living-room/ceiling-lamp")).unwrap();
    assert_eq!(home.bus.retained_event(ceiling, &schema("switch@1")).unwrap().payload["on"], true);
    let bad = run(home.wrath(), &["scenes", "save", "Too bright", "--set", "Bedroom=brightness:101"]).await;
    assert!(!bad.status.success());
}

#[tokio::test]
async fn scene_activation_without_an_answer_names_the_device_and_exits_unsuccessfully() {
    let home = start_home().await;
    let save = run(home.wrath(), &["scenes", "save", "Warm up", "--set", "Heater=on"]).await;
    assert!(save.status.success(), "{}", text(&save.stderr));

    let plain = run(home.wrath(), &["scenes", "activate", "Warm up"]).await;
    assert_eq!(plain.status.code(), Some(1));
    let message = text(&plain.stderr);
    assert!(message.contains("0 of 1 settings applied"), "{message}");
    assert!(message.contains("1 sent with no answer in time (Heater)"), "{message}");

    let json = run(home.wrath(), &["--json", "scenes", "activate", "Warm up"]).await;
    assert_eq!(json.status.code(), Some(1));
    let body = json_of(&json);
    assert_eq!(body["ok"], false, "{body}");
    assert_eq!(body["confirmed"], 0);
    assert_eq!(body["rejected"], 0);
    assert_eq!(body["no_answer"], 1);
    assert_eq!(body["no_answer_devices"], json!(["Heater"]));
    assert!(body["error"]["message"].as_str().unwrap().contains("Heater"));
}

#[tokio::test]
async fn scene_room_capture_only_restores_the_named_rooms() {
    let home = start_home().await;
    for device in ["Bedroom/Lamp", "Patio/Lamp", "Ceiling Lamp"] {
        assert!(run(home.wrath(), &["on", device]).await.status.success());
    }
    let save = run(home.wrath(), &[
        "--json", "scenes", "save", "Evening", "--room", "Bedroom", "--room", "Living Room",
    ]).await;
    assert!(save.status.success(), "{}", text(&save.stderr));
    assert_eq!(json_of(&save)["devices"], 2);
    for device in ["Bedroom/Lamp", "Patio/Lamp", "Ceiling Lamp"] {
        assert!(run(home.wrath(), &["off", device]).await.status.success());
    }
    assert!(run(home.wrath(), &["scenes", "activate", "Evening"]).await.status.success());
    for (path, on) in [("/home/bedroom/lamp", true), ("/home/living-room/ceiling-lamp", true), ("/home/patio/lamp", false)] {
        let id = home.bus.paths().resolve(&p(path)).unwrap();
        assert_eq!(home.bus.retained_event(id, &schema("switch@1")).unwrap().payload["on"], on, "{path}");
    }
}

#[tokio::test]
async fn integration_scene_is_listed_and_activated_but_managed_at_its_source() {
    let home = start_home().await;
    let scene = schema("scene@1");
    home.bus.schemas().register(Schema::new(scene.clone(), json!({})).with_retained(true)).unwrap();
    let id = home.bus.paths().register_owned(
        p("/home/kitchen/sunset"), vec![scene.clone()], vec![scene.clone()], PrincipalId::new(OWNER).unwrap(),
    ).unwrap();
    let list = run(home.wrath(), &["--json", "scenes"]).await;
    let listed = json_of(&list);
    assert_eq!(listed["scenes"][0]["name"], "Sunset", "{listed}");
    assert_eq!(listed["scenes"][0]["source"], "integration");
    assert_eq!(listed["scenes"][0]["id"], format!("integration:{}", id.id));
    let table = run(home.wrath(), &["scenes"]).await;
    assert!(text(&table.stdout).contains("Integration"));
    let card = text(&run(home.wrath(), &["scenes", "show", "Sunset"]).await.stdout);
    assert!(card.contains("Kitchen") && card.contains("Integration"), "{card}");
    let detail = json_of(&run(home.wrath(), &["scenes", "show", "Sunset", "--json"]).await);
    assert_eq!(detail["source"], "integration");
    assert!(home.bus.retained_event(id, &scene).is_none());
    for args in [&["scenes", "rename", "Sunset", "--to", "Dinner"][..], &["scenes", "remove", "Sunset"]] {
        let edit = run(home.wrath(), args).await;
        assert!(!edit.status.success());
        assert!(text(&edit.stderr).contains("integration"), "{}", text(&edit.stderr));
    }
    let activate = run(home.wrath(), &["scenes", "activate", "Sunset"]).await;
    assert!(activate.status.success(), "{}", text(&activate.stderr));
    assert_eq!(home.bus.retained_event(id, &scene).unwrap().payload, json!({"active": true}));

    let save = run(home.wrath(), &["scenes", "save", "Evening", "--set", "Ceiling Lamp=off"]).await;
    assert!(save.status.success(), "{}", text(&save.stderr));
    let both = json_of(&run(home.wrath(), &["--json", "scenes"]).await);
    assert_eq!(both["scenes"][0]["source"], "saved");
    assert_eq!(both["scenes"][1]["source"], "integration");
}

const HA_TOKEN: &str = "fixture-ha-access-only";

fn import_ha(dir: &Scratch) -> Command {
    let mut cmd = Command::new(wrath_bin());
    cmd.current_dir(&dir.0)
        .env_clear()
        .env("HOME", &dir.0)
        .env("WRATH_TOKEN", "fixture-hub-only")
        .env("WRATH_URL", "http://127.0.0.1:1")
        .args(["import", "ha"]);
    cmd
}

async fn inspect_ha(dir: &Scratch, args: &[&str], reject: bool) -> Output {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cmd = import_ha(dir);
    cmd.env("WRATH_HA_TOKEN", HA_TOKEN)
        .arg("--url")
        .arg(format!("http://{}/", listener.local_addr().unwrap()));
    let server = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
        let frame = |v: Value| Message::Text(v.to_string().into());
        ws.send(frame(json!({"type":"auth_required"})))
            .await
            .unwrap();
        let auth = ws.next().await.unwrap().unwrap();
        let auth: Value = serde_json::from_str(auth.to_text().unwrap()).unwrap();
        assert_eq!(auth["type"], "auth");
        if reject {
            assert_eq!(auth["access_token"], "fixture-explicit-rejected");
            ws.send(frame(
                json!({"type":"auth_invalid","message":auth["access_token"]}),
            ))
            .await
            .unwrap();
            return;
        }
        assert_eq!(auth["access_token"], HA_TOKEN);
        ws.send(frame(json!({"type":"auth_ok"}))).await.unwrap();
        // An exact transcript rejects service calls, subscriptions and any extra request.
        for (expected, result) in [
            ("get_config", json!({})),
            (
                "config/area_registry/list",
                json!([{"area_id":"k","name":"Küche"}]),
            ),
            (
                "config/device_registry/list",
                json!([{"id":"d","area_id":"k"}]),
            ),
            (
                "config/entity_registry/list",
                json!([
                    {"entity_id":"light.ceiling","device_id":"d","platform":"hue"},
                    {"entity_id":"sensor.door","platform":"ring"},
                    {"entity_id":"sensor.other","platform":"custom"}
                ]),
            ),
            (
                "get_states",
                json!([
                    {"entity_id":"light.ceiling","state":"on"},
                    {"entity_id":"automation.night","state":"off","attributes":{"friendly_name":"Good night"}}
                ]),
            ),
        ] {
            let request = ws.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
            assert_eq!(request["type"], expected);
            ws.send(frame(
                json!({"type":"result","id":request["id"],"success":true,"result":result}),
            ))
            .await
            .unwrap();
        }
        assert!(matches!(ws.next().await, Some(Ok(Message::Close(_)))));
    };
    let (out, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(run(cmd, args), server)
    })
    .await
    .expect("inspection finishes and disconnects");
    for credential in [HA_TOKEN, "fixture-hub-only", "fixture-explicit-rejected"] {
        assert!(!text(&out.stdout).contains(credential));
        assert!(!text(&out.stderr).contains(credential));
    }
    out
}

#[tokio::test]
async fn ha_import_only_reads_and_never_clobbers_rooms_without_force() {
    let dir = Scratch::new();
    let file = dir.0.join("rooms.toml");
    let preview = inspect_ha(&dir, &[], false).await;
    assert!(preview.status.success(), "{}", text(&preview.stderr));
    let preview = text(&preview.stdout);
    for expected in [
        "Küche",
        "hue",
        "Plugin",
        "ring",
        "ha_bridge",
        "Good night",
        "Disabled",
        "[[rooms]]",
    ] {
        assert!(preview.contains(expected), "{preview}");
    }
    assert!(!file.exists());
    let save = ["--json", "--write-rooms", "rooms.toml"];
    let out = inspect_ha(&dir, &save, false).await;
    assert!(out.status.success(), "{}", text(&out.stdout));
    let report = json_of(&out);
    assert_eq!(report["entity_count"], 4);
    assert_eq!(report["rooms"][0]["entity_count"], 1);
    assert_eq!(report["platforms"][0]["wrath_support"], "BridgeOnly");
    assert_eq!(report["checklist"][0]["enabled"], false);
    let starter = report["rooms_toml"].as_str().unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), starter);
    assert!(preview.ends_with(starter));

    std::fs::write(&file, "keep me").unwrap();
    let refused = inspect_ha(&dir, &save, false).await;
    assert!(!refused.status.success());
    assert_eq!(json_of(&refused)["error"]["code"], "rooms_exist");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep me");
    let forced = inspect_ha(&dir, &["--write-rooms", "rooms.toml", "--force"], false).await;
    assert!(forced.status.success(), "{}", text(&forced.stderr));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), starter);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[tokio::test]
async fn ha_import_rejects_remote_hosts_and_never_uses_hub_credentials_or_prints_auth_errors() {
    let dir = Scratch::new();
    for (args, code) in [
        (vec!["--json", "--token", HA_TOKEN], "ha_url"),
        (vec!["--json", "--url", "http://127.0.0.1:1"], "ha_token"),
        (
            vec![
                "--json",
                "--url",
                "https://example.org",
                "--token",
                HA_TOKEN,
            ],
            "ha_url",
        ),
    ] {
        let out = run(import_ha(&dir), &args).await;
        assert!(!out.status.success());
        assert_eq!(json_of(&out)["error"]["code"], code);
        assert!(!text(&out.stdout).contains(HA_TOKEN));
    }
    let reject = inspect_ha(
        &dir,
        &["--json", "--token", "fixture-explicit-rejected"],
        true,
    )
    .await;
    assert_eq!(reject.status.code(), Some(4));
    assert_eq!(json_of(&reject)["error"]["code"], "ha_auth");
}
