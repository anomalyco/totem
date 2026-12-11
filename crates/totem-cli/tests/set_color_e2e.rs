//! End-to-end tests for `totem set <DEVICE> color <COLOR>`.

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
        let dir = std::env::temp_dir().join(format!("totem-cli-color-{}", uuid::Uuid::now_v7()));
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
    let bus = EventBus::new("home-cli-color");
    bus.grants().set_policy_active(true);
    let root = PrincipalId::root();
    let owner = PrincipalId::new("/adapters/demo").unwrap();
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Approve, BusAction::Request] {
        allow(&bus, &root, action, "/**");
    }
    for action in [BusAction::Emit, BusAction::Receive] {
        allow(&bus, &owner, action, "/**");
    }
    for name in ["switch@1", "brightness@1", "color@1"] {
        bus.schemas()
            .register(Schema::new(schema(name), json!({})).with_retained(true))
            .unwrap();
    }

    bus.paths()
        .register_owned(
            p("/home/office/office-1"),
            vec![schema("switch@1"), schema("brightness@1"), schema("color@1")],
            vec![schema("switch@1"), schema("brightness@1"), schema("color@1")],
            owner.clone(),
        )
        .unwrap();
    let office = bus.paths().resolve(&p("/home/office/office-1")).unwrap();
    bus.emit(Event::fact(
        office,
        p("/home/office/office-1"),
        schema("switch@1"),
        json!({"on": true}),
        owner.clone(),
        Origin::Adapter,
    ))
    .unwrap();

    let (tx, received) = mpsc::unbounded_channel();
    let requests = bus.subscribe(Route::new(
        owner.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Latest { capacity: 32 },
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
                event.payload.clone(),
                owner.clone(),
                Origin::Adapter,
            ));
        }
    });

    let root_token = bus
        .grants()
        .mint_stream_token(
            &root,
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            600,
        )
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

async fn run_cli(home: &Home, args: &[&str]) -> Output {
    let mut cmd = Command::new(totem_bin());
    cmd.env("HOME", &home.scratch.0)
        .env("XDG_CONFIG_HOME", &home.scratch.0)
        .env("TOTEM_URL", &home.url)
        .env("TOTEM_TOKEN", &home.root_token)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.output().await.unwrap()
}

#[tokio::test]
async fn totem_set_color_sends_canonical_hue_and_saturation() {
    let mut home = start_home().await;

    let out = run_cli(&home, &["set", "Office/Office 1", "color", "#FF6A00"]).await;
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let (path, req_schema, payload) =
        tokio::time::timeout(Duration::from_secs(2), home.received.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(path, "/home/office/office-1");
    assert_eq!(req_schema, "color@1");
    assert!((payload["hue"].as_f64().unwrap() - 24.94).abs() < 0.01, "{payload}");
    assert!((payload["saturation"].as_f64().unwrap() - 1.0).abs() < 1e-6, "{payload}");

    let out_named = run_cli(&home, &["set", "Office 1", "color", "orange"]).await;
    assert!(out_named.status.success());
    let (_, req_schema, payload) =
        tokio::time::timeout(Duration::from_secs(2), home.received.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(req_schema, "color@1");
    assert!((payload["hue"].as_f64().unwrap() - 38.82).abs() < 0.05, "{payload}");
}