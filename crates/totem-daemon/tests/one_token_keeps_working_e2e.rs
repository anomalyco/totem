//! One access token keeps working, on a real hub, with no restart: what a request read or was
//! refused never sticks to the token.
//!
//! An assistant, a family member and a guest each read the home (the device list, paths,
//! rooms: what `totem status`, the command line and the assistant server do first), act on an
//! everyday device 20 times, are refused a lock where their role says so, have one action fail
//! at the device, and act again, all with one token. The devices are run by an integration that
//! talks to the network, so everything it reports is untrusted content, as for a real one.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;
use totem_adapter_state::PrincipalRole;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass,
};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_one_token_keeps_working";
const LIGHT: &str = "/home/hall/light";
const BROKEN: &str = "/home/hall/broken-light";
const DOOR: &str = "/home/entry/front-door";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap()
}

fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "totem-one-token-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .unwrap()
}

fn things() -> [(&'static str, &'static str); 3] {
    [(LIGHT, "switch@1"), (BROKEN, "switch@1"), (DOOR, "lock@1")]
}

/// A network integration: it reports each device's state when it starts and answers every
/// request, the broken light with an error.
struct NetworkHome {
    manifest: AdapterManifest,
    ready: watch::Sender<bool>,
}

#[async_trait]
impl Adapter for NetworkHome {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let mut subs = Vec::new();
        for (path, name) in things() {
            let thing = ctx.register_thing(p(path), vec![schema(name)], vec![schema(name)])?;
            let state = if name == "lock@1" {
                json!({ "locked": true })
            } else {
                json!({ "on": false })
            };
            ctx.emit(Event::fact(
                thing,
                p(path),
                schema(name),
                state,
                ctx.principal().clone(),
                Origin::ExternalUntrusted,
            ))?;
            subs.push((
                path,
                ctx.subscribe(
                    RouteFilter::new(GrantTarget::ExactPath(p(path)), SchemaPattern::Exact(schema(name)))
                        .with_retained(false),
                    DeliveryClass::Reliable { capacity: 64 },
                ),
            ));
        }
        let _ = self.ready.send(true);
        let mut tasks = Vec::new();
        for (path, sub) in subs {
            let ctx = ctx.clone();
            tasks.push(tokio::spawn(async move {
                while let Some(delivery) = sub.recv().await {
                    let request = delivery.event;
                    if matches!(request.kind, EventKind::Request { .. }) {
                        let (name, body) = if path == BROKEN {
                            (
                                "adapter.error@1",
                                json!({ "ok": false, "code": "egress_failed", "message": "outbound request failed" }),
                            )
                        } else {
                            ("home.confirmed@1", json!({ "applied": true }))
                        };
                        let _ = ctx.emit(Event::response_to(
                            &request,
                            schema(name),
                            body,
                            ctx.principal().clone(),
                            Origin::ExternalUntrusted,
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

async fn start_home(daemon: &RunningDaemon) {
    let bus = daemon.bus();
    for descriptor in [
        totem_adapter_sdk::schemas::lock_schema(),
        totem_adapter_sdk::schemas::switch_schema(),
        Schema::new(schema("home.confirmed@1"), json!({ "type": "object" })),
        Schema::new(schema("adapter.error@1"), json!({ "type": "object" })),
    ] {
        let _ = bus.schemas().register(descriptor);
    }
    let me = PrincipalId::new("/adapters/network-home").unwrap();
    let bus_grants = [BusAction::Receive, BusAction::Emit]
        .into_iter()
        .map(|action| {
            Grant::new(
                me.clone(),
                action,
                GrantTarget::PathGlob(PathGlob::new("/home/**").unwrap()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
        })
        .collect();
    let names = vec![schema("switch@1"), schema("lock@1")];
    let (ready, mut ready_rx) = watch::channel(false);
    let home = NetworkHome {
        manifest: AdapterManifest {
            name: "network-home".to_string(),
            version: "0.1.0".to_string(),
            principal: me,
            principal_kind: PrincipalKind::ExternalUntrusted,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/home"),
            is_policy_adapter: false,
            schemas_emitted: names
                .iter()
                .cloned()
                .chain([schema("home.confirmed@1"), schema("adapter.error@1")])
                .collect(),
            schemas_accepted: names,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        },
        ready,
    };
    daemon.start_adapter(Arc::new(home)).unwrap();
    while !*ready_rx.borrow() {
        ready_rx.changed().await.unwrap();
    }
}

fn mint(daemon: &RunningDaemon, name: &str, role: PrincipalRole) -> String {
    daemon
        .state_store()
        .mint_principal(PrincipalId::new(format!("/principals/{name}")).unwrap(), role, name)
        .unwrap()
        .bearer_token
}

struct Client {
    http: reqwest::Client,
    addr: SocketAddr,
    token: String,
    who: &'static str,
}

impl Client {
    async fn read(&self, route: &str) {
        let response = self
            .http
            .get(format!("http://{}{route}", self.addr))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap();
        assert!(
            response.status().is_success(),
            "{} could not read {route}: {}",
            self.who,
            response.status()
        );
    }

    /// `POST /v1/requests`: the HTTP status and the body.
    async fn request(&self, path: &str, schema_name: &str, payload: Value) -> (u16, Value) {
        let response = self
            .http
            .post(format!("http://{}/v1/requests", self.addr))
            .bearer_auth(&self.token)
            .json(&json!({
                "path": path,
                "schema": schema_name,
                "payload": payload,
                "deadline_ms": 10_000,
            }))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn light_on(&self, what: &str) {
        let (status, body) = self.request(LIGHT, "switch@1", json!({ "on": true })).await;
        assert_eq!(status, 200, "{} {what}: {body}", self.who);
        assert_eq!(
            body.pointer("/outcome/kind/type").and_then(Value::as_str),
            Some("response"),
            "{} {what}: {body}",
            self.who
        );
    }

    async fn reads_the_home(&self) {
        for route in ["/v1/devices", "/v1/paths", "/v1/rooms", "/v1/integrations", "/v1/approvals"] {
            self.read(route).await;
        }
    }

    async fn lock_is_refused(&self) {
        let (status, body) = self.request(DOOR, "lock@1", json!({ "locked": false })).await;
        assert_eq!(status, 403, "{} reached the lock: {body}", self.who);
        assert_eq!(body.pointer("/error/code"), Some(&json!("not_allowed")), "{body}");
    }

    async fn broken_light_fails(&self) {
        let (status, body) = self.request(BROKEN, "switch@1", json!({ "on": true })).await;
        assert_ne!(status, 403, "{} was refused the broken light: {body}", self.who);
        assert_ne!(
            body.pointer("/outcome/kind/type").and_then(Value::as_str),
            Some("rejection"),
            "{} was refused the broken light: {body}",
            self.who
        );
    }

    /// Reads, 20 actions, a refused lock (where the role refuses it), a failed action, then
    /// an action again: every allowed step works.
    async fn walk(&self, refused_a_lock: bool) {
        self.light_on("before reading").await;
        self.reads_the_home().await;
        for attempt in 1..=20 {
            self.light_on(&format!("action {attempt} after reading the home")).await;
        }
        if refused_a_lock {
            self.lock_is_refused().await;
            self.light_on("after being refused the lock").await;
        }
        self.broken_light_fails().await;
        self.light_on("after the broken light failed").await;
        self.reads_the_home().await;
        self.light_on("after reading the home again").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_token_keeps_working_after_reads_refusals_and_failures() {
    let dir = TempDir(std::env::temp_dir().join(format!("totem-one-token-{}", Uuid::now_v7())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let daemon = DaemonRuntime::start(hub_config(&dir.0)).await.unwrap();
    start_home(&daemon).await;
    let http = reqwest::Client::new();
    let addr = daemon.http_addr();

    let assistant = Client {
        http: http.clone(),
        addr,
        token: mint(&daemon, "assistant", PrincipalRole::Agent),
        who: "the assistant",
    };
    assistant.walk(true).await;
    // Seeing the scenes is still allowed after all of that.
    let (status, body) = assistant
        .request("/adapters/flow", "scene.list.request@1", json!({}))
        .await;
    assert_eq!(status, 200, "the assistant could not list the scenes: {body}");
    assert_eq!(
        body.pointer("/outcome/kind/type").and_then(Value::as_str),
        Some("response"),
        "{body}"
    );

    let family = Client {
        http: http.clone(),
        addr,
        token: mint(&daemon, "alex", PrincipalRole::Family),
        who: "a family member",
    };
    family.walk(false).await;

    let guest = Client {
        http,
        addr,
        token: mint(&daemon, "visitor", PrincipalRole::Guest),
        who: "a guest",
    };
    guest.walk(true).await;

    daemon.shutdown().await.unwrap();
}
