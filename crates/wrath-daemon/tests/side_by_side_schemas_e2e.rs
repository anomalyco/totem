//! Integrations that report the same kind of reading start side by side on one real hub.
//!
//! WLED, TP-Link and Zigbee all report a light's colour as `color@1`; Cameras and Frigate both
//! report `detection@1` and `doorbell.ring@1`. The hub refuses a second, different definition
//! of a name, so while each integration shipped its own, whichever started second never
//! started: its status said "another part of the hub already defines color@1 messages
//! differently" and it retried for ever. Here a hub with no integrations adds one of a pair,
//! waits until it has started, then adds the other; another hub adds them the other way round.
//!
//! "Started" is the integration's first word from the hub's status watcher once it is added:
//! it says why its device is not answering (nothing listens at the loopback addresses used
//! here). A refused definition is also a first word, so a clash shows up as that word.
//! Cameras say "running" as soon as their camera is handed to the hub, before the camera has
//! registered anything, so for Cameras "started" is the camera's own first report on the hub
//! (`availability@1`, down because nothing answers), heard by a listener. Everything is
//! waited for as an event; nothing polls or sleeps.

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
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use wrath_daemon::supervise::StatusBoard;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_side_by_side_schemas_01";
const VAULT_PASSPHRASE: &str = "wrath-e2e-side-by-side-schemas-vault";
/// What the hub says when an integration's definition of a name differs from one it has.
const CLASH: &str = "messages differently";
/// Bounds a wait that should end in well under a second, so a broken hub fails instead of hanging.
const HANG_GUARD: Duration = Duration::from_secs(30);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wrath-side-by-side-schemas-{}",
            uuid::Uuid::now_v7()
        ));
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
bus_id = "side-by-side-schemas-e2e"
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

/// One integration as the app adds it: its id and the values from its form, each pointing at
/// a loopback address where nothing answers.
#[derive(Clone, Copy)]
enum Integration {
    Wled,
    Kasa,
    Zigbee,
    Cameras,
    Frigate,
}

impl Integration {
    fn id(self) -> &'static str {
        match self {
            Self::Wled => "wled",
            Self::Kasa => "kasa",
            Self::Zigbee => "zigbee",
            Self::Cameras => "camera",
            Self::Frigate => "frigate",
        }
    }

    fn values(self) -> Value {
        match self {
            Self::Wled => json!({ "devices": [{ "name": "Shelf", "host": "127.0.0.1" }] }),
            Self::Kasa => json!({
                "devices": []
            }),
            Self::Zigbee => json!({ "host": "127.0.0.1", "port": 1 }),
            Self::Cameras => json!({ "devices": [{ "name": "Porch", "host": "127.0.0.1", "port": 1 }] }),
            Self::Frigate => json!({
                "devices": [{ "name": "Recorder", "host": "127.0.0.1", "backend": "frigate" }]
            }),
        }
    }
}

/// Hears every `availability@1` report on the hub, by path.
struct Listener {
    manifest: AdapterManifest,
    heard: Mutex<Option<mpsc::UnboundedSender<String>>>,
}

fn availability() -> SchemaName {
    SchemaName::parse("availability@1").expect("schema name")
}

impl Listener {
    fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<String>) {
        let me = PrincipalId::new("/adapters/side-by-side-schemas-listener").expect("principal");
        let manifest = AdapterManifest {
            name: "side-by-side-schemas-listener".to_string(),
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
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(availability()),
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
                GrantTarget::PathGlob(PathGlob::any()),
                SchemaPattern::Exact(availability()),
            ),
            DeliveryClass::Reliable { capacity: 64 },
        );
        let Some(tx) = self.heard.lock().expect("listener").take() else {
            return Ok(());
        };
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                delivery = sub.recv() => {
                    let Some(delivery) = delivery else { return Ok(()) };
                    let _ = tx.send(delivery.event.path.as_str().to_string());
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
    heard: tokio::sync::Mutex<mpsc::UnboundedReceiver<String>>,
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
        Self {
            _dir: dir,
            daemon,
            client: reqwest::Client::new(),
            heard: tokio::sync::Mutex::new(heard),
        }
    }

    /// Adds `integration` and returns its first word once added: started, or why not.
    async fn add(&self, integration: Integration) -> (IntegrationState, Option<String>) {
        let id = integration.id();
        let mut board = self.daemon.integration_watcher();
        let response = self
            .client
            .post(format!("http://{}/v1/integrations/{id}", self.daemon.http_addr()))
            .bearer_auth(ROOT_TOKEN)
            .json(&json!({ "values": integration.values() }))
            .send()
            .await
            .expect("add request");
        let status = response.status();
        let body = response.text().await.expect("body");
        assert_eq!(status, StatusCode::CREATED, "adding {id}: {body}");
        if !matches!(integration, Integration::Cameras) {
            return first_word(&mut board, id).await;
        }
        // The camera's own first report, or the hub refusing what it registers.
        let mut heard = self.heard.lock().await;
        let reported = async {
            loop {
                let path = heard.recv().await.expect("listener is running");
                if path.starts_with("/cameras/") {
                    return path;
                }
            }
        };
        let refused = board.wait_for(|board| {
            board
                .get(id)
                .and_then(wrath_daemon::integrations::IntegrationStatus::message)
                .is_some_and(|said| said.contains(CLASH))
        });
        tokio::select! {
            _ = reported => (IntegrationState::Running, None),
            found = refused => {
                let found = found.expect("hub is running");
                let status = found.get(id).expect("status");
                (status.state(), status.message().map(str::to_owned))
            }
            () = tokio::time::sleep(HANG_GUARD) => panic!("the camera never reported anything"),
        }
    }

    async fn stop(self) {
        self.daemon.shutdown().await.expect("clean shutdown");
    }
}

/// The first thing `id`'s status says: that it runs, or a message about why it does not.
async fn first_word(
    board: &mut watch::Receiver<StatusBoard>,
    id: &str,
) -> (IntegrationState, Option<String>) {
    let found = tokio::time::timeout(
        HANG_GUARD,
        board.wait_for(|board| {
            board.get(id).is_some_and(|status| {
                status.message().is_some() || status.state() == IntegrationState::Running
            })
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("{id} never reported anything"))
    .expect("hub is running");
    let status = found.get(id).expect("status");
    (status.state(), status.message().map(str::to_owned))
}

fn assert_started(id: &str, (state, message): &(IntegrationState, Option<String>)) {
    let said = message.as_deref().unwrap_or_default();
    assert!(
        !said.contains(CLASH),
        "{id} could not start next to the other integration ({state:?}): {said}"
    );
}

/// Adds `first`, then `second`, to one hub; both must start.
async fn both_start(first: Integration, second: Integration) {
    let hub = Hub::start().await;
    let one = hub.add(first).await;
    assert_started(first.id(), &one);
    let two = hub.add(second).await;
    assert_started(second.id(), &two);
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wled_then_kasa_both_start_on_one_hub() {
    both_start(Integration::Wled, Integration::Kasa).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kasa_then_wled_both_start_on_one_hub() {
    both_start(Integration::Kasa, Integration::Wled).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wled_then_zigbee_both_start_on_one_hub() {
    both_start(Integration::Wled, Integration::Zigbee).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zigbee_then_wled_both_start_on_one_hub() {
    both_start(Integration::Zigbee, Integration::Wled).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kasa_then_zigbee_both_start_on_one_hub() {
    both_start(Integration::Kasa, Integration::Zigbee).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zigbee_then_kasa_both_start_on_one_hub() {
    both_start(Integration::Zigbee, Integration::Kasa).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cameras_then_frigate_both_start_on_one_hub() {
    both_start(Integration::Cameras, Integration::Frigate).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frigate_then_cameras_both_start_on_one_hub() {
    both_start(Integration::Frigate, Integration::Cameras).await;
}
