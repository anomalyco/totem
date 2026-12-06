//! `totem --token` with an assistant's token, against a real hub: reading the home (which
//! every command does first), a refused lock and a failed device never stick to the token.
//!
//! The devices are run by an integration that talks to the network, so everything it reports,
//! and every answer it gives, is untrusted content, as for a real one.

use std::path::PathBuf;
use std::process::Output;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use tokio::process::Command;
use tokio::sync::watch;
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SandboxCapability, Schema, SchemaName, SchemaPattern,
    SubscriberClass,
};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_cli_one_token_keeps_working";
const LAMP: &str = "/home/hall/lamp";
const BROKEN: &str = "/home/hall/broken-lamp";
const DOOR: &str = "/home/entry/front-door";

struct Scratch(PathBuf);

impl Drop for Scratch {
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

fn hub_config(dir: &std::path::Path) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "totem-cli-one-token"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}/data"
state_db = "{dir}/data/state.db"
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
    [(LAMP, "switch@1"), (BROKEN, "switch@1"), (DOOR, "lock@1")]
}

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
                        let answer = if path == BROKEN {
                            Event::response_to(
                                &request,
                                schema("adapter.error@1"),
                                json!({ "ok": false, "code": "egress_failed", "message": "outbound request failed" }),
                                ctx.principal().clone(),
                                Origin::ExternalUntrusted,
                            )
                        } else {
                            Event::response_to(
                                &request,
                                request.schema.clone(),
                                request.payload.clone(),
                                ctx.principal().clone(),
                                Origin::ExternalUntrusted,
                            )
                        };
                        let _ = ctx.emit(answer);
                        if path != BROKEN {
                            let _ = ctx.emit(Event::fact(
                                request.thing_id,
                                request.path.clone(),
                                request.schema.clone(),
                                request.payload.clone(),
                                ctx.principal().clone(),
                                Origin::ExternalUntrusted,
                            ));
                        }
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
        Schema::new(schema("switch@1"), json!({})).with_retained(true),
        Schema::new(schema("lock@1"), json!({}))
            .with_retained(true)
            .with_safety(totem_core::SafetyClass::Critical),
        Schema::new(schema("adapter.error@1"), json!({})),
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
            schemas_emitted: names.iter().cloned().chain([schema("adapter.error@1")]).collect(),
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

fn text(out: &Output) -> String {
    format!(
        "exit {:?}\n{}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

struct Totem {
    url: String,
    token: String,
    home: PathBuf,
}

impl Totem {
    async fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_totem"))
            .env_remove("TOTEM_URL")
            .env_remove("TOTEM_TOKEN")
            .env_remove("TOTEM_CONFIG")
            .env("HOME", &self.home)
            .current_dir(&self.home)
            .args(["--url", &self.url, "--token", &self.token])
            .args(args)
            .kill_on_drop(true)
            .output()
            .await
            .unwrap()
    }

    async fn lamp_on(&self, what: &str) {
        let out = self.run(&["on", "Lamp"]).await;
        assert_eq!(out.status.code(), Some(0), "{what}: {}", text(&out));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totem_with_an_assistant_token_keeps_working() {
    let scratch = Scratch(std::env::temp_dir().join(format!("totem-cli-one-token-{}", uuid::Uuid::now_v7())));
    std::fs::create_dir_all(scratch.0.join("data")).unwrap();
    let daemon = DaemonRuntime::start(hub_config(&scratch.0)).await.unwrap();
    start_home(&daemon).await;
    let token = daemon
        .state_store()
        .mint_principal(
            PrincipalId::new("/principals/assistant").unwrap(),
            // The role as `totemd access mint --role agent` spells it.
            serde_json::from_value(json!("agent")).unwrap(),
            "Assistant",
        )
        .unwrap()
        .bearer_token;
    let totem = Totem {
        url: format!("http://{}", daemon.http_addr()),
        token,
        home: scratch.0.clone(),
    };

    for read in [&["status"][..], &["devices"][..], &["rooms"][..]] {
        let out = totem.run(read).await;
        assert_eq!(out.status.code(), Some(0), "totem {read:?}: {}", text(&out));
    }
    for attempt in 1..=20 {
        totem.lamp_on(&format!("action {attempt} after reading the home")).await;
    }

    let out = totem.run(&["unlock", "Front door", "--yes"]).await;
    assert_eq!(out.status.code(), Some(4), "the assistant was not refused the lock: {}", text(&out));
    totem.lamp_on("after being refused the lock").await;

    let out = totem.run(&["on", "Broken lamp"]).await;
    assert_eq!(out.status.code(), Some(1), "a device that failed: {}", text(&out));
    totem.lamp_on("after a device failed").await;

    let out = totem.run(&["scenes"]).await;
    assert_eq!(out.status.code(), Some(0), "the scenes after all that: {}", text(&out));

    daemon.shutdown().await.unwrap();
}
