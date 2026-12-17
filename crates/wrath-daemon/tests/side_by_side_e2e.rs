//! Two integrations that report the same kind of reading run side by side on one real hub.
//!
//! WLED reports a light's state as `switch@1`; Helpers
//! registers the same schema for its switches. The hub refuses a second, different
//! definition of a name, so when each integration shipped its own, whichever started second
//! never started. Here a hub with no integrations adds WLED (at a loopback address where
//! nothing answers) and then Helpers, and another hub adds them the other way round; both
//! integrations must start every time.
//!
//! "Started" is read from what each integration does after registering its definitions:
//! WLED starts its polling script, and Helpers mounts its switch and publishes
//! its state. Both are waited for as events (the hub's status watcher and a subscription), so
//! nothing here polls or sleeps.

use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Grant, GrantEffect, GrantTarget, Path, PathGlob, PrincipalId, PrincipalKind, RouteFilter,
    SandboxCapability, SchemaName, SchemaPattern, SubscriberClass,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::integrations::IntegrationState;
use wrath_daemon::supervise::StatusBoard;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_side_by_side_0123456";
const VAULT_PASSPHRASE: &str = "wrath-e2e-side-by-side-vault";
const HELPER_SWITCH: &str = "/helpers/guest-mode";
/// Bounds a wait that should end in well under a second, so a broken hub fails instead of hanging.
const HANG_GUARD: Duration = Duration::from_secs(30);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-side-by-side-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn env(name: &str) -> Option<String> {
    match name {
        "WRATH_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "WRATH_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    }
}

/// A hub with its own parts only: no integration at all.
fn config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "side-by-side-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, env).expect("fixture config")
}

/// Hears the Helpers switch's state, the first thing Helpers publishes once it is running.
struct Listener {
    manifest: AdapterManifest,
    heard: Mutex<Option<mpsc::UnboundedSender<Value>>>,
}

fn schema(name: &str) -> SchemaName {
    SchemaName::parse(name).expect("schema name")
}

impl Listener {
    fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<Value>) {
        let me = PrincipalId::new("/adapters/side-by-side-listener").expect("principal");
        let manifest = AdapterManifest {
            name: "side-by-side-listener".to_string(),
            version: "0.1.0".to_string(),
            principal: me.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/e2e/listener").expect("prefix"),
            is_policy_adapter: false,
            schemas_emitted: Vec::new(),
            schemas_accepted: Vec::new(),
            bus_grants: vec![Grant::new(
                me,
                BusAction::Receive,
                GrantTarget::PathGlob(PathGlob::new("/helpers/**").expect("glob")),
                SchemaPattern::Exact(schema("helper.boolean@1")),
                GrantEffect::Allow,
                PrincipalId::root(),
            )],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(Self { manifest, heard: Mutex::new(Some(tx)) }), rx)
    }
}

#[async_trait]
impl Adapter for Listener {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        let sub = ctx.subscribe_observer(
            RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/helpers/**")?),
                SchemaPattern::Exact(schema("helper.boolean@1")),
            ),
            DeliveryClass::Reliable { capacity: 32 },
        );
        let Some(tx) = self.heard.lock().expect("listener").take() else {
            return Ok(());
        };
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                delivery = sub.recv() => {
                    let Some(delivery) = delivery else { return Ok(()) };
                    if delivery.event.path.as_str() == HELPER_SWITCH {
                        let _ = tx.send(delivery.event.payload.clone());
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }
    }
}

struct Hub {
    _dir: TempDir,
    daemon: RunningDaemon,
    client: reqwest::Client,
    heard: mpsc::UnboundedReceiver<Value>,
}

impl Hub {
    async fn start() -> Self {
        let dir = TempDir::new();
        let daemon = DaemonRuntime::start_with_options(config(&dir.0), wrath_daemon::runtime::DaemonOptions {
            plugin_network: Some(wrath_daemon::plugins::PluginNetwork {
                lan_ranges: vec!["127.0.0.0/8".into()],
                bind: std::net::Ipv4Addr::LOCALHOST,
                broadcast: std::net::Ipv4Addr::LOCALHOST,
            }),
            ..Default::default()
        }).await.expect("hub starts");
        let (listener, heard) = Listener::new();
        daemon.start_adapter(listener).expect("listener starts");
        Self { _dir: dir, daemon, client: reqwest::Client::new(), heard }
    }

    async fn add(&self, id: &str, values: Value) {
        let response = self
            .client
            .post(format!("http://{}/v1/integrations/{id}", self.daemon.http_addr()))
            .bearer_auth(ROOT_TOKEN)
            .json(&json!({ "values": values }))
            .send()
            .await
            .expect("add request");
        let status = response.status();
        let body = response.text().await.expect("body");
        assert_eq!(status, StatusCode::CREATED, "adding {id}: {body}");
    }

    /// Wait for the bundled script to start after the hub registers its schemas.
    async fn add_wled(&self) {
        let mut board = self.daemon.integration_watcher();
        self.add("wled", json!({"devices": [{"name": "Kitchen", "host": "127.0.0.1"}]}))
            .await;
        tokio::time::timeout(HANG_GUARD, board.wait_for(|statuses| {
            statuses.get("wled").is_some_and(|s| s.state() == IntegrationState::Running)
        })).await.expect("WLED starts").unwrap();
    }

    /// Adds Helpers with one switch and waits for the switch's state, which Helpers publishes
    /// only once every definition it needs is registered.
    async fn add_helpers(&mut self) {
        let mut board = self.daemon.integration_watcher();
        self.add("helpers", json!({"switches": [{"name": "Guest mode"}]})).await;
        let heard = tokio::select! {
            heard = self.heard.recv() => heard.expect("listener is running"),
            failure = wait_for_message(&mut board, "helpers") => panic!("Helpers did not start: {failure}"),
            () = tokio::time::sleep(HANG_GUARD) => panic!("Helpers never published its switch"),
        };
        assert_eq!(heard, json!({"on": false}));
    }

    fn state_of(&self, id: &str) -> (IntegrationState, Option<String>) {
        let board = self.daemon.integrations();
        let status = board.get(id).unwrap_or_else(|| panic!("{id} has a status"));
        (status.state(), status.message().map(str::to_owned))
    }

    async fn stop(self) {
        self.daemon.shutdown().await.expect("clean shutdown");
    }
}

/// The first message `id`'s status carries: why it is not working, or what it reports.
async fn wait_for_message(board: &mut watch::Receiver<StatusBoard>, id: &str) -> String {
    let found = tokio::time::timeout(
        HANG_GUARD,
        board.wait_for(|board| board.get(id).is_some_and(|status| status.message().is_some())),
    )
    .await
    .unwrap_or_else(|_| panic!("{id} never reported anything"))
    .expect("hub is running");
    found.get(id).and_then(|status| status.message().map(str::to_owned)).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wled_then_helpers_both_start_on_one_hub() {
    let mut hub = Hub::start().await;
    hub.add_wled().await;
    hub.add_helpers().await;
    assert_eq!(hub.state_of("wled").0, IntegrationState::Running);
    assert_eq!(hub.state_of("helpers").0, IntegrationState::Running);
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helpers_then_wled_both_start_on_one_hub() {
    let mut hub = Hub::start().await;
    hub.add_helpers().await;
    hub.add_wled().await;
    assert_eq!(hub.state_of("helpers").0, IntegrationState::Running);
    hub.stop().await;
}
