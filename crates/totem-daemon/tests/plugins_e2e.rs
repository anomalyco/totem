//! Plugins on a real hub: two files dropped into `<data_dir>/plugins/<id>/` become an
//! integration the app lists, sets up with its generic form, runs and controls.
//!
//! - `examples/plugins/wiz` is listed in `/v1/integrations/catalog` with the form its manifest
//!   derives, added from the API, finds a fake WiZ bulb on `127.0.0.1` and switches it.
//! - `examples/plugins/nuki` keeps its token sealed in the vault under `/adapters/nuki`, says
//!   on its form that the token crosses the network unencrypted, and its lock is
//!   `SafetyClass::Critical` because the hub's table says so: the owner's request goes
//!   straight through, a family member's waits for the owner's approval.
//! - A folder that is not a plain, well-formed plugin is left out, and the hub starts anyway.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::{TcpListener, UdpSocket};
use totem_adapter_state::PrincipalRole;
use totem_core::{PrincipalId, SafetyClass, SchemaName};
use totem_daemon::config::DaemonConfig;
use totem_daemon::plugins::PluginNetwork;
use totem_daemon::runtime::{DaemonOptions, DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_plugins_0123456789";
const VAULT_KEY: &str = "plugins-e2e-vault-passphrase-0123456789";
const TOKEN: &str = "nuki-bridge-token-from-the-form";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-plugins-e2e-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "totem-plugins-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{TOTEM_VAULT_KEY}}"
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| match name {
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "TOTEM_VAULT_KEY" => Some(VAULT_KEY.to_string()),
        _ => None,
    })
    .expect("fixture configuration")
}

fn example(id: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/plugins")
        .join(id)
}

/// Drops `examples/plugins/<id>` into the hub's plugins folder, its device port moved to the
/// fake's.
fn install(data_dir: &FsPath, id: &str, from: &str, to: &str) {
    let dir = data_dir.join("plugins").join(id);
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = std::fs::read_to_string(example(id).join("plugin.toml")).unwrap();
    assert!(manifest.contains(from));
    std::fs::write(dir.join("plugin.toml"), manifest.replace(from, to)).unwrap();
    std::fs::copy(example(id).join("codec.js"), dir.join("codec.js")).unwrap();
}

/// A WiZ bulb on loopback.
async fn fake_wiz(on: Arc<Mutex<bool>>) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let Ok(request) = serde_json::from_slice::<Value>(&buf[..n]) else {
                continue;
            };
            let reply = match request["method"].as_str() {
                Some("getSystemConfig") => {
                    json!({ "method": "getSystemConfig", "result": { "mac": "a8bb50000001", "moduleName": "ESP10_SOCKET_06" } })
                }
                Some("getPilot") => {
                    json!({ "method": "getPilot", "result": { "state": *on.lock().unwrap() } })
                }
                Some("setPilot") => {
                    if let Some(state) = request["params"]["state"].as_bool() {
                        *on.lock().unwrap() = state;
                    }
                    json!({ "method": "setPilot", "result": { "success": true } })
                }
                _ => continue,
            };
            let _ = socket.send_to(reply.to_string().as_bytes(), from).await;
        }
    });
    port
}

#[derive(Clone, Default)]
struct Bridge {
    state: Arc<Mutex<u64>>,
    tokens: Arc<Mutex<Vec<String>>>,
}

async fn nuki_list(
    State(bridge): State<Bridge>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let token = query.get("token").cloned().unwrap_or_default();
    bridge.tokens.lock().unwrap().push(token.clone());
    if token != TOKEN {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let state = *bridge.state.lock().unwrap();
    Json(json!([{ "nukiId": 11, "deviceType": 0, "name": "Front door", "lastKnownState": { "state": state, "batteryChargeState": 80 } }])).into_response()
}

async fn nuki_action(
    State(bridge): State<Bridge>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let token = query.get("token").cloned().unwrap_or_default();
    bridge.tokens.lock().unwrap().push(token.clone());
    if token != TOKEN {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    *bridge.state.lock().unwrap() = if query.get("action").map(String::as_str) == Some("2") {
        1
    } else {
        3
    };
    Json(json!({ "success": true })).into_response()
}

async fn fake_bridge(bridge: Bridge) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = Router::new()
        .route("/list", get(nuki_list))
        .route("/lockAction", get(nuki_action))
        .with_state(bridge);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    port
}

struct Api {
    client: reqwest::Client,
    addr: SocketAddr,
}

impl Api {
    async fn call(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (reqwest::StatusCode, Value) {
        let mut request = self
            .client
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("the hub answers");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn get(&self, path: &str) -> Value {
        self.call(ROOT_TOKEN, reqwest::Method::GET, path, None)
            .await
            .1
    }

    /// `POST /v1/requests`: the outcome's kind and the whole answer.
    async fn request(
        &self,
        token: &str,
        path: &str,
        schema: &str,
        payload: Value,
    ) -> (String, Value) {
        let body =
            json!({ "path": path, "schema": schema, "payload": payload, "deadline_ms": 15_000 });
        let (status, body) = self
            .call(token, reqwest::Method::POST, "/v1/requests", Some(body))
            .await;
        let kind = body
            .pointer("/outcome/kind/type")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("http {status}"));
        (kind, body)
    }

    /// Waits until a device at `path` is listed.
    async fn device(&self, path: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let devices = self.get("/v1/devices").await;
            if devices.to_string().contains(&format!("\"{path}\"")) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{path} was never listed: {devices}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn approval(&self, path: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let body = self.get("/v1/approvals").await;
            if let Some(found) = body["approvals"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|a| a["device_path"] == json!(path))
            {
                return found.clone();
            }
            assert!(
                Instant::now() < deadline,
                "no approval for {path} was ever listed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn entry<'a>(catalog: &'a Value, id: &str) -> &'a Value {
    let found: Vec<&Value> = catalog["integrations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["id"] == json!(id))
        .collect();
    assert_eq!(found.len(), 1, "one catalog entry for {id}");
    found[0]
}

fn mint(daemon: &RunningDaemon, name: &str, role: PrincipalRole) -> String {
    daemon
        .state_store()
        .mint_principal(
            PrincipalId::new(format!("/principals/{name}")).unwrap(),
            role,
            name,
        )
        .expect("token minted")
        .bearer_token
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plugins_dropped_into_the_data_folder_are_listed_added_run_and_guarded() {
    let dir = TempDir::new();
    let bulb_on = Arc::new(Mutex::new(false));
    let wiz_port = fake_wiz(Arc::clone(&bulb_on)).await;
    let bridge = Bridge {
        state: Arc::new(Mutex::new(3)),
        tokens: Arc::default(),
    };
    let nuki_port = fake_bridge(bridge.clone()).await;
    install(&dir.0, "wiz", "port = 38899", &format!("port = {wiz_port}"));
    install(
        &dir.0,
        "nuki",
        "port = 8080",
        &format!("port = {nuki_port}"),
    );
    // Folders the hub must leave out, and still start.
    install(&dir.0, "kasa", "id = \"kasa\"", "id = \"not-kasa\"");
    std::fs::create_dir_all(dir.0.join("plugins/broken")).unwrap();
    std::fs::write(
        dir.0.join("plugins/broken/plugin.toml"),
        "id = \"broken\"\nversion = \"1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.0.join("plugins/broken/codec.js"),
        "function identify(r) { return []; }",
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(example("shelly"), dir.0.join("plugins/shelly")).unwrap();

    let options = DaemonOptions {
        plugin_network: Some(PluginNetwork {
            lan_ranges: vec!["127.0.0.0/8".to_string()],
            bind: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
        }),
        ..DaemonOptions::default()
    };
    let daemon = DaemonRuntime::start_with_options(hub_config(&dir.0), options)
        .await
        .expect("the hub starts");
    let api = Api {
        client: reqwest::Client::new(),
        addr: daemon.http_addr(),
    };

    // The hub's own definitions, before any plugin mounted anything.
    let schemas = daemon.bus().schemas();
    assert_eq!(
        schemas
            .get(&SchemaName::parse("lock@1").unwrap())
            .unwrap()
            .safety,
        SafetyClass::Critical
    );
    assert_eq!(
        schemas
            .get(&SchemaName::parse("cover@1").unwrap())
            .unwrap()
            .safety,
        SafetyClass::Critical
    );
    assert!(schemas
        .get(&SchemaName::parse("availability@1").unwrap())
        .is_some());
    assert!(schemas.get(&SchemaName::parse("name@1").unwrap()).is_some());

    // The catalog lists both plugins with the forms their manifests derive, and nothing else.
    let catalog = api.get("/v1/integrations/catalog").await;
    let wiz = entry(&catalog, "wiz");
    assert_eq!(wiz["name"], json!("WiZ"));
    assert_eq!(wiz["state"], json!("not_added"));
    assert_eq!(wiz["add"], json!("form"));
    assert_eq!(wiz["fields"][0]["key"], json!("lights"));
    assert_eq!(wiz["fields"][0]["kind"], json!("group"));
    let nuki = entry(&catalog, "nuki");
    assert_eq!(nuki["category"], json!("security"));
    let token = nuki["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["key"] == json!("token"))
        .unwrap();
    assert_eq!(token["kind"], json!("secret"));
    assert!(token["help"]
        .as_str()
        .unwrap()
        .starts_with("Bridge token crosses your network unencrypted."));
    // A folder named for another id, a manifest that does not derive, and a symbolic link: none
    // is loaded, and the hub runs.
    for left_out in ["kasa", "shelly"] {
        let manifest = std::fs::read_to_string(example(left_out).join("plugin.toml")).unwrap();
        let summary = totem_plugin_host::PluginManifest::parse(&manifest)
            .unwrap()
            .summary;
        let listed = catalog["integrations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["summary"] == json!(summary));
        assert!(!listed, "the {left_out} plugin was not loaded");
    }
    for id in ["not-kasa", "broken"] {
        assert!(
            !catalog["integrations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["id"] == json!(id)),
            "{id}"
        );
    }

    // WiZ: added with its typed address, finds the bulb and switches it.
    let (status, added) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::POST,
            "/v1/integrations/wiz",
            Some(json!({ "values": { "lights": [{ "name": "Desk", "host": "127.0.0.1" }] } })),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");
    assert_eq!(added["integration"]["state"], json!("running"), "{added}");
    api.device("/wiz/a8bb50000001").await;
    let (kind, body) = api
        .request(
            ROOT_TOKEN,
            "/wiz/a8bb50000001",
            "switch@1",
            json!({ "on": true }),
        )
        .await;
    assert_eq!(kind, "response", "{body}");
    assert!(*bulb_on.lock().unwrap(), "the bulb is on");
    assert_eq!(
        entry(&api.get("/v1/integrations/catalog").await, "wiz")["state"],
        json!("added")
    );

    // Nuki: the token is sealed in the vault and never kept with the settings.
    let (status, added) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::POST,
            "/v1/integrations/nuki",
            Some(json!({ "values": { "bridges": [{ "name": "Bridge", "host": "127.0.0.1" }], "token": TOKEN } })),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");
    let sealed = daemon
        .vault_store()
        .unwrap()
        .get(&PrincipalId::new("/adapters/nuki").unwrap(), "token")
        .unwrap()
        .expect("the token is in the vault");
    assert_eq!(sealed.value.as_str().unwrap(), TOKEN);
    let kept = std::fs::read_to_string(dir.0.join("plugin-settings/nuki.json")).unwrap();
    assert!(
        !kept.contains(TOKEN),
        "the token is not kept beside the settings"
    );
    let settings = api.get("/v1/integrations/nuki/settings").await;
    assert_eq!(
        settings["secrets"]["token"]["saved"],
        json!(true),
        "{settings}"
    );
    assert!(settings["values"].get("token").is_none());

    api.device("/nuki/nuki-11").await;
    // The owner: straight through.
    let (kind, body) = api
        .request(
            ROOT_TOKEN,
            "/nuki/nuki-11",
            "lock@1",
            json!({ "locked": true }),
        )
        .await;
    assert_eq!(kind, "response", "{body}");
    assert_eq!(*bridge.state.lock().unwrap(), 1);
    // A family member: waits for the owner's approval.
    let family = mint(&daemon, "sam", PrincipalRole::Family);
    let waiting = {
        let api = Api {
            client: reqwest::Client::new(),
            addr: daemon.http_addr(),
        };
        let family = family.clone();
        tokio::spawn(async move {
            api.request(
                &family,
                "/nuki/nuki-11",
                "lock@1",
                json!({ "locked": false }),
            )
            .await
        })
    };
    let approval = api.approval("/nuki/nuki-11").await;
    assert_eq!(
        *bridge.state.lock().unwrap(),
        1,
        "still locked while it waits"
    );
    let (status, _) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::POST,
            &format!("/v1/approvals/{}", approval["id"].as_str().unwrap()),
            Some(json!({
                "correlation_id": approval["correlation_id"],
                "payload_hash": approval["payload_hash"],
                "expires_at": approval["expires_at"],
                "approved": true,
            })),
        )
        .await;
    assert!(status.is_success());
    let (kind, body) = waiting.await.unwrap();
    assert_eq!(kind, "response", "{body}");
    assert_eq!(
        *bridge.state.lock().unwrap(),
        3,
        "unlocked once the owner allowed it"
    );
    assert!(
        bridge.tokens.lock().unwrap().iter().all(|t| t == TOKEN),
        "every call carried the vault's token"
    );

    // Removed: its devices, settings and token go.
    let (status, body) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::DELETE,
            "/v1/integrations/nuki",
            None,
        )
        .await;
    assert!(status.is_success(), "{body}");
    assert!(daemon
        .vault_store()
        .unwrap()
        .get(&PrincipalId::new("/adapters/nuki").unwrap(), "token")
        .unwrap()
        .is_none());
    assert!(!dir.0.join("plugin-settings/nuki.json").exists());
    assert_eq!(
        entry(&api.get("/v1/integrations/catalog").await, "nuki")["state"],
        json!("not_added")
    );

    daemon.shutdown().await.expect("the hub stops");
}

#[cfg(unix)]
#[test]
fn symlinked_plugins_root_is_refused_fail_closed() {
    let dir = TempDir::new();
    let outside = dir.0.join("outside");
    install(&outside, "wiz", "port = 38899", "port = 38899");
    std::os::unix::fs::symlink(outside.join("plugins"), dir.0.join("plugins")).unwrap();

    let plugins = totem_daemon::plugins::Plugins::new(&dir.0, None);
    plugins.scan(&|_| false);
    assert!(
        plugins.all().is_empty(),
        "a symlinked plugins root must load no plugins"
    );
}
