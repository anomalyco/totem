//! End-to-end tests for `totem devices identify <DEVICE...> [--seconds N]`.

use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use totem_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, Route, RouteFilter, Schema, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};
use totem_server::ServerAdapter;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn totem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_totem")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("totem-cli-identify-{}", uuid::Uuid::now_v7()));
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
    supervisor: Arc<Supervisor>,
    url: String,
    root_token: String,
    scratch: Scratch,
    received: mpsc::UnboundedReceiver<(String, String, Value)>,
}

impl Drop for Home {
    fn drop(&mut self) {
        self.supervisor.shutdown_all();
    }
}

const OWNER: &str = "/adapters/demo";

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
    bus.schemas()
        .register(Schema::new(schema("identify.request@1"), json!({})))
        .unwrap();

    // Ceiling Lamp: supports switch@1 and identify.request@1
    bus.paths()
        .register_owned(
            p("/home/kitchen/ceiling-lamp"),
            vec![schema("switch@1")],
            vec![schema("switch@1"), schema("identify.request@1")],
            owner.clone(),
        )
        .unwrap();
    let lamp = bus.paths().resolve(&p("/home/kitchen/ceiling-lamp")).unwrap();
    bus.emit(Event::fact(
        lamp,
        p("/home/kitchen/ceiling-lamp"),
        schema("switch@1"),
        json!({"on": false}),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();

    // Front Door: lock that also supports identify.request@1 (standard safety, no --yes needed)
    bus.paths()
        .register_owned(
            p("/home/hall/front-door"),
            vec![schema("lock@1")],
            vec![schema("lock@1"), schema("identify.request@1")],
            owner.clone(),
        )
        .unwrap();
    let lock = bus.paths().resolve(&p("/home/hall/front-door")).unwrap();
    bus.emit(Event::fact(
        lock,
        p("/home/hall/front-door"),
        schema("lock@1"),
        json!({"locked": true}),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();

    // Heater: supports switch@1 only, not identify.request@1
    bus.paths()
        .register_owned(
            p("/home/garage/heater"),
            vec![schema("switch@1")],
            vec![schema("switch@1")],
            owner.clone(),
        )
        .unwrap();
    let heater = bus.paths().resolve(&p("/home/garage/heater")).unwrap();
    bus.emit(Event::fact(
        heater,
        p("/home/garage/heater"),
        schema("switch@1"),
        json!({"on": false}),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();

    let (tx, received) = mpsc::unbounded_channel();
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
            let _ = tx.send((
                event.path.as_str().to_owned(),
                event.schema.as_str().to_owned(),
                event.payload.clone(),
            ));
            let _ = integration_bus.emit(Event::response_to(
                event,
                event.schema.clone(),
                json!({"ok": true}),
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

    Home {
        supervisor,
        url: format!("http://{addr}"),
        root_token,
        scratch: Scratch::new(),
        received,
    }
}

impl Home {
    async fn run(&self, args: &[&str]) -> Output {
        Command::new(totem_bin())
            .args(args)
            .env_clear()
            .env("HOME", &self.scratch.0)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TOTEM_URL", &self.url)
            .env("TOTEM_TOKEN", &self.root_token)
            .current_dir(&self.scratch.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output()
            .await
            .unwrap()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn devices_identify_rejects_out_of_range_seconds() {
    let scratch = Scratch::new();
    for bad in ["0", "61"] {
        let out = Command::new(totem_bin())
            .args(["devices", "identify", "Ceiling", "Lamp", "--seconds", bad])
            .env_clear()
            .env("HOME", &scratch.0)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        let stderr = text(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "--seconds {bad} should exit 2: stdout={} stderr={stderr}",
            text(&out.stdout),
        );
        assert!(stderr.contains("--seconds"), "--seconds {bad}: {stderr}");
        assert!(!stderr.contains("unrecognized subcommand"), "--seconds {bad}: {stderr}");

        let json_out = Command::new(totem_bin())
            .args(["--json", "devices", "identify", "Ceiling", "Lamp", "--seconds", bad])
            .env_clear()
            .env("HOME", &scratch.0)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert_eq!(
            json_out.status.code(),
            Some(2),
            "--json --seconds {bad} should exit 2: {}",
            text(&json_out.stdout)
        );
        let body: Value = serde_json::from_slice(&json_out.stdout).expect("valid json error");
        assert_eq!(body["error"]["code"], "usage", "{body}");
        assert!(
            body["error"]["message"].as_str().unwrap_or_default().contains("--seconds"),
            "--seconds {bad}: {body}"
        );
    }
}

#[test]
fn cli_parses_devices_identify_and_bounds_seconds() {
    use clap::Parser;
    use totem_cli::cli::{Cli, Command, DevicesCommand};

    let cli = Cli::try_parse_from(["totem", "devices", "identify", "Kitchen", "lamp"]).unwrap();
    match cli.command {
        Command::Devices(args) => match args.command {
            Some(DevicesCommand::Identify { device, seconds }) => {
                assert_eq!(device, vec!["Kitchen", "lamp"]);
                assert_eq!(seconds, None);
            }
            other => panic!("unexpected subcommand: {other:?}"),
        },
        other => panic!("unexpected command: {other:?}"),
    }

    for valid in [1u16, 10, 60] {
        let s = valid.to_string();
        let cli = Cli::try_parse_from(["totem", "devices", "identify", "Lamp", "--seconds", &s]).unwrap();
        match cli.command {
            Command::Devices(args) => match args.command {
                Some(DevicesCommand::Identify { seconds, .. }) => assert_eq!(seconds, Some(valid)),
                other => panic!("unexpected subcommand: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }
    }

    for invalid in ["0", "61", "-1", "abc"] {
        assert!(
            Cli::try_parse_from(["totem", "devices", "identify", "Lamp", "--seconds", invalid]).is_err(),
            "--seconds {invalid} should be rejected"
        );
    }
}

#[tokio::test]
async fn devices_identify_dispatches_default_and_custom_duration() {
    let mut home = start_home().await;

    // Default duration (10 s)
    let out = home.run(&["devices", "identify", "Ceiling", "Lamp"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        text(&out.stdout),
        text(&out.stderr)
    );
    let stdout = text(&out.stdout);
    assert!(stdout.contains("Ceiling Lamp is identifying for 10 s"), "{stdout}");

    let (path, req_schema, payload) = tokio::time::timeout(Duration::from_secs(2), home.received.recv())
        .await
        .expect("request arrived")
        .expect("channel open");
    assert_eq!(path, "/home/kitchen/ceiling-lamp");
    assert_eq!(req_schema, "identify.request@1");
    assert_eq!(payload, json!({"duration_s": 10}));

    // Custom duration with --json
    let out = home
        .run(&["--json", "devices", "identify", "Ceiling", "Lamp", "--seconds", "25"])
        .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        text(&out.stdout),
        text(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).expect("json output");
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["done"], "Ceiling Lamp is identifying for 25 s", "{body}");
    assert_eq!(body["device"]["name"], "Ceiling Lamp", "{body}");

    let (path, req_schema, payload) = tokio::time::timeout(Duration::from_secs(2), home.received.recv())
        .await
        .expect("request arrived")
        .expect("channel open");
    assert_eq!(path, "/home/kitchen/ceiling-lamp");
    assert_eq!(req_schema, "identify.request@1");
    assert_eq!(payload, json!({"duration_s": 25}));

    // Identifying a lock does not require interactive confirmation
    let out = home.run(&["devices", "identify", "Front", "Door", "--seconds", "5"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "identifying a lock should not ask for confirmation: stdout={} stderr={}",
        text(&out.stdout),
        text(&out.stderr)
    );
    let (path, req_schema, payload) = tokio::time::timeout(Duration::from_secs(2), home.received.recv())
        .await
        .expect("request arrived")
        .expect("channel open");
    assert_eq!(path, "/home/hall/front-door");
    assert_eq!(req_schema, "identify.request@1");
    assert_eq!(payload, json!({"duration_s": 5}));

    // Unsupported device fails cleanly in plain English
    let out = home.run(&["devices", "identify", "Heater"]).await;
    assert_eq!(out.status.code(), Some(1), "stderr={}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("Heater can't be identified"), "{stderr}");
}