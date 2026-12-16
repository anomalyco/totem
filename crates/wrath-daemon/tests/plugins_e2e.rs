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
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::{TcpListener, UdpSocket};
use wrath_adapter_state::PrincipalRole;
use wrath_core::{PrincipalId, SafetyClass, SchemaName};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::plugins::{PluginNetwork, PluginSettings};
use wrath_daemon::runtime::{DaemonOptions, DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_plugins_0123456789";
const VAULT_KEY: &str = "plugins-e2e-vault-passphrase-0123456789";
const TOKEN: &str = "nuki-bridge-token-from-the-form";

fn hub_config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-plugins-e2e"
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
    DaemonConfig::from_toml_str_with_env(&toml, |name| match name {
        "WRATH_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "WRATH_VAULT_KEY" => Some(VAULT_KEY.to_string()),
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
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let body = self.get("/v1/devices").await;
                if body["devices"].as_array().unwrap().iter().any(|d| d["path"] == path) {
                    return;
                }
            }
        }).await.unwrap_or_else(|_| panic!("{path} was never listed"));
    }

    async fn approval(&self, path: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let body = self.get("/v1/approvals").await;
                if let Some(found) = body["approvals"].as_array().unwrap().iter().find(|a| a["device_path"] == path) {
                    return found.clone();
                }
            }
        }).await.unwrap_or_else(|_| panic!("no approval for {path} was ever listed"))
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
async fn bundled_plugins_are_offered_before_install_and_start_on_add() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("plugins");
    std::fs::create_dir(&root).unwrap();
    let options = DaemonOptions {
        plugin_network: Some(PluginNetwork {
            lan_ranges: vec!["127.0.0.0/8".to_string()],
            bind: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
        }),
        ..Default::default()
    };
    let daemon = DaemonRuntime::start_with_options(hub_config(dir.path()), options).await.unwrap();
    let api = Api { client: reqwest::Client::new(), addr: daemon.http_addr() };
    let catalog = api.get("/v1/integrations/catalog").await;
    for (id, connection) in [
        ("august-yale", "cloud"),
        ("came-connect", "cloud"),
        ("ecobee", "cloud"),
        ("govee", "local"),
        ("govee-cloud", "cloud"),
        ("kasa", "local"),
        ("nuki", "local"),
        ("rachio", "cloud"),
        ("ring", "cloud"),
        ("schlage", "cloud"),
        ("shelly", "local"),
        ("somfy-tahoma", "local"),
        ("tesla", "cloud"),
        ("wiz", "local"),
        ("yeelight", "local"),
    ] {
        let offered = entry(&catalog, id);
        assert_eq!(offered["state"], "not_added", "{id}");
        assert_eq!(offered["connection"], connection, "{id}");
        assert_eq!(offered["add"], "form", "{id}");
        assert_eq!(offered["allowed"], true, "{id}");
        assert!(!offered["fields"].as_array().unwrap().is_empty(), "{id}");
    }
    assert!(entry(&catalog, "nuki")["fields"].as_array().unwrap().iter().any(|field|
        field["kind"] == "secret" && field["help"].as_str().is_some_and(|s| s.contains("unencrypted"))
    ));
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    let (status, refused) = api.call(
        ROOT_TOKEN, reqwest::Method::POST, "/v1/integrations/yeelight",
        Some(json!({"values":{"lights":[{"name":"Desk","host":"invalid"}]}})),
    ).await;
    assert_eq!(status, reqwest::StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    let retry = api.get("/v1/integrations/catalog").await;
    assert_eq!(entry(&retry, "yeelight"), entry(&catalog, "yeelight"));

    // A failure after validation must also leave the bundle available for a retry.
    let blocked = dir.path().join("integrations/yeelight.toml");
    std::fs::create_dir_all(&blocked).unwrap();
    let values = json!({"values":{"lights":[{"name":"Desk","host":"127.0.0.1"}]}});
    let (status, refused) = api.call(
        ROOT_TOKEN, reqwest::Method::POST, "/v1/integrations/yeelight", Some(values.clone()),
    ).await;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR, "{refused}");
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    std::fs::remove_dir(blocked).unwrap();

    // The vault accepts these fixture keys, but the newline makes them invalid HTTP
    // headers so the broker cannot connect to the real services.
    for (id, body) in [
        ("yeelight", values),
        ("rachio", json!({"values": {"api_key": "test\nkey"}})),
        ("schlage", json!({"values": {"api_key": "test\nkey", "access_token": "test\ntoken"}})),
    ] {
        let route = format!("/v1/integrations/{id}");
        let (status, added) = api.call(ROOT_TOKEN, reqwest::Method::POST, &route, Some(body)).await;
        assert_eq!(status, reqwest::StatusCode::CREATED, "{id}: {added}");
        assert_eq!(added["integration"]["state"], "running", "{id}: {added}");
        assert!(!root.join(id).exists());
        assert!(dir.path().join(format!("integrations/{id}.toml")).is_file());
        let settings = api.get(&format!("{route}/settings")).await;
        for field in entry(&catalog, id)["fields"].as_array().unwrap() {
            if field["kind"] == "secret" {
                let key = field["key"].as_str().unwrap();
                assert_eq!(settings["secrets"][key]["saved"], true, "{id}/{key}");
                assert!(settings["values"].get(key).is_none(), "{id}/{key}");
            }
        }
    }
    let after = api.get("/v1/integrations/catalog").await;
    for id in ["yeelight", "rachio", "schlage"] {
        assert_eq!(entry(&after, id)["state"], "added", "{id}");
        assert_eq!(entry(&after, id)["fields"], entry(&catalog, id)["fields"], "{id}");
    }
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    daemon.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plugins_dropped_into_the_data_folder_are_listed_added_run_and_guarded() {
    let dir = tempfile::tempdir().unwrap();
    let bulb_on = Arc::new(Mutex::new(false));
    let wiz_port = fake_wiz(Arc::clone(&bulb_on)).await;
    let bridge = Bridge {
        state: Arc::new(Mutex::new(3)),
        tokens: Arc::default(),
    };
    let nuki_port = fake_bridge(bridge.clone()).await;
    install(dir.path(), "wiz", "port = 38899", &format!("port = {wiz_port}"));
    install(
        dir.path(),
        "nuki",
        "port = 8080",
        &format!("port = {nuki_port}"),
    );
    // Folders the hub must leave out, and still start.
    install(dir.path(), "kasa", "id = \"kasa\"", "id = \"not-kasa\"");
    std::fs::create_dir_all(dir.path().join("plugins/broken")).unwrap();
    std::fs::write(
        dir.path().join("plugins/broken/plugin.toml"),
        "id = \"broken\"\nversion = \"1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("plugins/broken/codec.js"),
        "function identify(r) { return []; }",
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(example("shelly"), dir.path().join("plugins/shelly")).unwrap();

    let options = DaemonOptions {
        plugin_network: Some(PluginNetwork {
            lan_ranges: vec!["127.0.0.0/8".to_string()],
            bind: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
        }),
        ..DaemonOptions::default()
    };
    let daemon = DaemonRuntime::start_with_options(hub_config(dir.path()), options)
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

    // Each local plugin has one entry with the form its own manifest derives.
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
        let summary = wrath_plugin_host::PluginManifest::parse(&manifest)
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
    let kept = std::fs::read_to_string(dir.path().join("integrations/nuki.toml")).unwrap();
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
    assert!(!dir.path().join("integrations/nuki.toml").exists());
    assert_eq!(
        entry(&api.get("/v1/integrations/catalog").await, "nuki")["state"],
        json!("not_added")
    );

    daemon.shutdown().await.expect("the hub stops");
}

#[test]
fn overlapping_scan_cannot_refuse_an_already_loaded_plugin() {
    let dir = tempfile::tempdir().unwrap();
    install(dir.path(), "wiz", "id = \"wiz\"", "id = \"cast\"");
    std::fs::rename(
        dir.path().join("plugins/wiz"),
        dir.path().join("plugins/cast"),
    )
    .unwrap();
    let plugins = wrath_daemon::plugins::Plugins::new(dir.path(), None);
    plugins.scan(&|_| true);
    assert!(plugins.refused().contains_key("cast"));

    // Finish a successful scan while the older scan is still checking for a conflict.
    plugins.scan(&|_| {
        plugins.scan(&|_| false);
        true
    });
    assert!(plugins.get("cast").is_some());
    assert!(!plugins.refused().contains_key("cast"));
}

#[cfg(unix)]
#[test]
fn symlinked_plugins_root_is_refused_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    install(&outside, "wiz", "port = 38899", "port = 38899");
    std::os::unix::fs::symlink(outside.join("plugins"), dir.path().join("plugins")).unwrap();

    let plugins = wrath_daemon::plugins::Plugins::new(dir.path(), None);
    plugins.scan(&|_| false);
    assert!(
        plugins.all().is_empty(),
        "a symlinked plugins root must load no plugins"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_settings_migrate_once_and_inline_settings_take_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = dir.path().join("plugin-settings/yeelight.json");
    std::fs::create_dir(legacy.parent().unwrap()).unwrap();
    std::fs::write(&legacy, json!({
        "enabled": false, "values": {"lights": [{"name": "Desk", "host": "192.168.1.17"}]}
    }).to_string()).unwrap();
    let config = hub_config(dir.path());
    let merged = wrath_daemon::managed::merge_managed(&config);
    assert!(!merged.config.integrations["yeelight"].enabled);
    let hub = DaemonRuntime::start(config.clone()).await.unwrap();
    let api = Api { client: reqwest::Client::new(), addr: hub.http_addr() };
    let route = "/v1/integrations/yeelight/settings";
    assert_eq!(api.get(route).await["values"]["lights"][0]["name"], "Desk");
    let managed = dir.path().join("integrations/yeelight.toml");
    let saved = std::fs::read_to_string(&managed).unwrap();
    assert!(!legacy.exists());
    assert!(saved.contains("[integrations.yeelight]"));
    hub.shutdown().await.unwrap();

    let inline = DaemonConfig::from_toml_str(r#"
        [integrations.yeelight]
        enabled = false
        lights = [{ name = "Office", host = "192.168.1.18" }]
    "#).unwrap();
    let hub = DaemonRuntime::start(DaemonConfig { integrations: inline.integrations, ..config }).await.unwrap();
    let api = Api { client: reqwest::Client::new(), addr: hub.http_addr() };
    let settings = api.get(route).await;
    assert_eq!(settings["values"]["lights"][0]["name"], "Office");
    assert_eq!(settings["source"], "config_file");
    let (status, _) = api.call(ROOT_TOKEN, reqwest::Method::DELETE, "/v1/integrations/yeelight", None).await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT);
    assert_eq!(std::fs::read_to_string(&managed).unwrap(), saved);
    hub.shutdown().await.unwrap();
}

#[test]
fn check_inspects_handles_for_enabled_integrations_and_rejects_literal_keys() {
    use wrath_daemon::start_check::missing_secrets;
    let dir = tempfile::tempdir().unwrap();
    let mut config = hub_config(dir.path());
    config.integrations = DaemonConfig::from_toml_str(r#"
        [vault]
        enabled = true
        [integrations.rachio]
        api_key = "secret://api_key"
        [integrations.nuki]
        enabled = false
    "#).unwrap().integrations;
    let problems = missing_secrets(&config, &[]);
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].id, "rachio");
    assert!(problems[0].problem.contains("/adapters/rachio"));
    assert!(missing_secrets(&config, &[("/adapters/rachio".into(), "api_key".into())]).is_empty());
    config.integrations.get_mut("rachio").unwrap().fields["api_key"] = json!("literal-key");
    let problems = missing_secrets(&config, &[]);
    assert!(problems[0].problem.contains("secret://api_key"));
    assert!(!problems[0].problem.contains("literal-key"));

    config.integrations = DaemonConfig::from_toml_str(r#"
        [vault]
        enabled = true
        [integrations.ring]
        refresh_token = "secret://refresh_token"
        hardware_id = "secret://hardware_id"
    "#).unwrap().integrations;
    let mut saved = vec![("/adapters/ring".into(), "hardware_id".into())];
    let problems = missing_secrets(&config, &saved);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].problem.contains("__oauth_access"));
    saved.push(("/adapters/ring".into(), "__oauth_access".into()));
    assert!(missing_secrets(&config, &saved).is_empty());

    // A broken local override must never silently select different code.
    std::fs::create_dir_all(dir.path().join("plugins/ring")).unwrap();
    let problems = missing_secrets(&config, &saved);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].problem.contains("could not be loaded"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_sightings_reach_matching_plugins_without_configured_addresses() {
    use wrath_adapter_discovery::schemas::{all_discovery_schemas, discovery_found, discovery_lost};
    use wrath_core::{Event, Origin, Path};

    for (transport, service, port_from_service) in [
        ("mdns", "_fixture._udp.local.", true),
        ("ssdp", "urn:fixture:light:1", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        install(dir.path(), "wiz", "port = 38899", &format!("port = {port}"));
        let manifest = dir.path().join("plugins/wiz/plugin.toml");
        let raw = std::fs::read_to_string(&manifest).unwrap();
        std::fs::write(&manifest, raw.replace("broadcast = true",
            "mdns = \"_fixture._udp\"\nssdp_st = \"urn:fixture:light:1\"")).unwrap();
        let options = DaemonOptions {
            plugin_network: Some(PluginNetwork {
                lan_ranges: vec!["127.0.0.0/8".into()],
                bind: Ipv4Addr::LOCALHOST,
                broadcast: Ipv4Addr::LOCALHOST,
            }),
            ..Default::default()
        };
        let hub = DaemonRuntime::start_with_options(hub_config(dir.path()), options).await.unwrap();
        let api = Api { client: reqwest::Client::new(), addr: hub.http_addr() };
        let (status, added) = api.call(ROOT_TOKEN, reqwest::Method::POST, "/v1/integrations/wiz",
            Some(json!({"values": {}}))).await;
        assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");
        for schema in all_discovery_schemas() {
            hub.bus().schemas().register(schema).unwrap();
        }
        let path = Path::new("/adapters/discovery/fixture").unwrap();
        let thing = hub.bus().paths().register(path.clone(), vec![discovery_found(), discovery_lost()], vec![]).unwrap();
        let emit = |schema, payload| {
            hub.bus().emit(Event::fact(thing, path.clone(), schema, payload,
                PrincipalId::root(), Origin::Adapter)).unwrap();
        };
        let now = chrono::Utc::now();
        let sighting = json!({
            "transport": transport, "service_type": service, "fingerprint": "fixture",
            "instance_name": "Desk", "scope": "lan", "addresses": ["127.0.0.1"],
            "port": port_from_service.then_some(port), "ttl_secs": 300, "first_seen": now,
            "last_seen": now, "expires_at": now + chrono::Duration::seconds(300)
        });
        let mut other = sighting.clone();
        other["service_type"] = json!("other");
        emit(discovery_found(), other);
        let mut buf = [0; 1024];
        assert!(tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut buf)).await.is_err());
        emit(discovery_found(), sighting.clone());
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await.unwrap().unwrap();
        let probe: Value = serde_json::from_slice(&buf[..len]).unwrap();
        assert_eq!(probe["method"], "getSystemConfig");
        socket.send_to(br#"{"method":"getSystemConfig","result":{"mac":"a8bb50000001","moduleName":"ESP10_SOCKET_06"}}"#, from).await.unwrap();
        api.device("/wiz/a8bb50000001").await;
        emit(discovery_lost(), json!({
            "transport": transport, "service_type": service, "fingerprint": "fixture",
            "instance_name": "Desk", "scope": "lan", "reason": "ttl_expired", "lost_at": now
        }));
        hub.shutdown().await.unwrap();
    }
}

/// A mock newline-framed JSON-over-TCP device on loopback.
async fn fake_tcp_strip(on: Arc<Mutex<bool>>) -> u16 {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let on = Arc::clone(&on);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let Ok(req) = serde_json::from_str::<Value>(line.trim()) else {
                        break;
                    };
                    let id = req["id"].as_u64().unwrap_or(0);
                    let reply = match req["method"].as_str() {
                        Some("identify") => json!({ "id": "strip-1", "name": "TCP Strip" }),
                        Some("get_state") => json!({ "id": id, "on": *on.lock().unwrap() }),
                        Some("set_power") => {
                            if let Some(state) = req["params"]["on"].as_bool() {
                                *on.lock().unwrap() = state;
                            }
                            json!({ "id": id, "ok": true })
                        }
                        _ => json!({ "id": id, "error": "unknown" }),
                    };
                    let wire = format!("{reply}\n");
                    if reader.get_mut().write_all(wire.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_framed_plugin_discovers_and_switches_through_wrathd() {
    let dir = tempfile::tempdir().unwrap();
    let strip_on = Arc::new(Mutex::new(false));
    let tcp_port = fake_tcp_strip(Arc::clone(&strip_on)).await;

    let plugin_dir = dir.path().join("plugins/tcp-strip");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    std::fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            r#"
id = "tcp-strip"
name = "TCP Strip"
category = "lights"
summary = "Newline JSON-over-TCP strip"

[tcp]
port = {tcp_port}
framing = "newline"

[discovery]
probe = '{{"id":0,"method":"identify"}}'
targets = "strips"

[poll]
every_secs = 30

[profiles]
bulb = ["switch"]
"#
        ),
    )
    .unwrap();
    std::fs::write(
        plugin_dir.join("codec.js"),
        r#"
function identify(reply) {
  const m = reply.json();
  return [{ id: m.id, profile: "bulb", name: m.name }];
}
function poll(dev) {
  return { id: 1, method: "get_state" };
}
function decodeState(dev, reply) {
  const m = reply.json();
  if (typeof m.on !== "boolean") return {};
  return { switch: { on: m.on } };
}
function encodeCommand(dev, cmd) {
  if (cmd.trait === "switch") {
    return { id: 2, method: "set_power", params: { on: !!cmd.payload.on } };
  }
  return null;
}
"#,
    )
    .unwrap();

    let options = DaemonOptions {
        plugin_network: Some(PluginNetwork {
            lan_ranges: vec!["127.0.0.0/8".to_string()],
            bind: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
        }),
        ..DaemonOptions::default()
    };
    let daemon = DaemonRuntime::start_with_options(hub_config(dir.path()), options)
        .await
        .expect("the hub starts");
    let api = Api {
        client: reqwest::Client::new(),
        addr: daemon.http_addr(),
    };

    let (status, added) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::POST,
            "/v1/integrations/tcp-strip",
            Some(json!({ "values": { "strips": [{ "name": "TCP Strip", "host": "127.0.0.1" }] } })),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");

    api.device("/tcp-strip/strip-1").await;

    let (kind, body) = api
        .request(
            ROOT_TOKEN,
            "/tcp-strip/strip-1",
            "switch@1",
            json!({ "on": true }),
        )
        .await;
    assert_eq!(kind, "response", "{body}");
    assert!(*strip_on.lock().unwrap(), "TCP strip switched on");

    let (kind, body) = api
        .request(
            ROOT_TOKEN,
            "/tcp-strip/strip-1",
            "switch@1",
            json!({ "on": false }),
        )
        .await;
    assert_eq!(kind, "response", "{body}");
    assert!(!*strip_on.lock().unwrap(), "TCP strip switched off");

    daemon.shutdown().await.expect("the hub stops");
}

/// A mock HTTP + chunked SSE server on loopback for push plugin E2E tests.
async fn fake_sse_panel(
    ev_rx: tokio::sync::mpsc::Receiver<String>,
    sse_connected: Arc<tokio::sync::Notify>,
) -> u16 {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ev_rx = Arc::new(tokio::sync::Mutex::new(Some(ev_rx)));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ev_rx = Arc::clone(&ev_rx);
            let sse_connected = Arc::clone(&sse_connected);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut first = String::new();
                if reader.read_line(&mut first).await.unwrap_or(0) == 0 {
                    return;
                }
                // Drain HTTP headers until empty line.
                let mut hdr = String::new();
                loop {
                    hdr.clear();
                    if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" || hdr == "\n" {
                        break;
                    }
                }
                if first.starts_with("GET /info ") {
                    let body = r#"{"id":"hall-panel","name":"Hall Panel"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                } else if first.starts_with("GET /state ") {
                    let body = r#"{"on":false}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                } else if first.starts_with("GET /events ") {
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nCache-Control: no-cache\r\n\r\n";
                    if reader.get_mut().write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = reader.get_mut().flush().await;
                    sse_connected.notify_one();
                    let Some(mut rx) = ev_rx.lock().await.take() else {
                        return;
                    };
                    while let Some(data) = rx.recv().await {
                        let event_bytes = format!("data: {data}\n\n");
                        let chunk = format!("{:x}\r\n{event_bytes}\r\n", event_bytes.len());
                        if reader.get_mut().write_all(chunk.as_bytes()).await.is_err() {
                            break;
                        }
                        if reader.get_mut().flush().await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_push_plugin_publishes_button_number_and_select_facts() {
    use wrath_core::{
        DeliveryClass, EventKind, GrantTarget, PathGlob, Route, RouteFilter, SchemaPattern,
        SubscriberClass,
    };

    let dir = tempfile::tempdir().unwrap();
    let (ev_tx, ev_rx) = tokio::sync::mpsc::channel::<String>(16);
    let sse_connected = Arc::new(tokio::sync::Notify::new());
    let port = fake_sse_panel(ev_rx, Arc::clone(&sse_connected)).await;

    let plugin_dir = dir.path().join("plugins/panel-sse");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    std::fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            r#"
id = "panel-sse"
name = "Panel SSE"
category = "sensors"
summary = "Local SSE push panel"

[http]
port = {port}
cleartext = true
stream = {{ kind = "sse", path = "/events" }}

[discovery]
probe = "/info"
targets = "panels"

[profiles]
sensor = ["switch", "button", "number", "select"]
"#
        ),
    )
    .unwrap();
    std::fs::write(
        plugin_dir.join("codec.js"),
        r#"
function identify(reply) {
  const info = reply.json();
  return [{ id: info.id, profile: "sensor", name: info.name }];
}
function poll(dev) {
  return "/state";
}
function decodeState(dev, reply) {
  const s = reply.json();
  return { switch: { on: !!s.on } };
}
function decodeEvent(dev, frame) {
  const ev = frame.json();
  const out = {};
  if (ev.action !== undefined) out.button = { action: String(ev.action), button: 1 };
  if (ev.value !== undefined) out.number = { value: Number(ev.value) };
  if (ev.option !== undefined) out.select = { option: String(ev.option) };
  return out;
}
function encodeCommand(dev, cmd) {
  if (cmd.trait === "switch") {
    return { method: "POST", path: "/switch", body: { on: !!cmd.payload.on } };
  }
  if (cmd.trait === "number") {
    return { method: "POST", path: "/number", body: { value: Number(cmd.payload.value) } };
  }
  if (cmd.trait === "select") {
    return { method: "POST", path: "/select", body: { option: String(cmd.payload.option) } };
  }
  return null;
}
"#,
    )
    .unwrap();

    let options = DaemonOptions {
        plugin_network: Some(PluginNetwork {
            lan_ranges: vec!["127.0.0.0/8".to_string()],
            bind: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
        }),
        ..DaemonOptions::default()
    };
    let daemon = DaemonRuntime::start_with_options(hub_config(dir.path()), options)
        .await
        .expect("the hub starts");
    let api = Api {
        client: reqwest::Client::new(),
        addr: daemon.http_addr(),
    };

    let sub = daemon.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/panel-sse/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Latest { capacity: 64 },
    ));

    let (status, added) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::POST,
            "/v1/integrations/panel-sse",
            Some(json!({ "values": { "panels": [{ "name": "Hall Panel", "host": "127.0.0.1" }] } })),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");

    api.device("/panel-sse/hall-panel").await;
    tokio::time::timeout(Duration::from_secs(10), sse_connected.notified())
        .await
        .expect("SSE stream connected");

    // Emit number@1, select@1, and TWO consecutive identical button@1 presses.
    ev_tx.send(r#"{"value":42}"#.to_string()).await.unwrap();
    ev_tx.send(r#"{"option":"night"}"#.to_string()).await.unwrap();
    ev_tx.send(r#"{"action":"single"}"#.to_string()).await.unwrap();
    ev_tx.send(r#"{"action":"single"}"#.to_string()).await.unwrap();

    let mut number_facts = Vec::new();
    let mut select_facts = Vec::new();
    let mut button_facts = Vec::new();

    tokio::time::timeout(Duration::from_secs(10), async {
        while number_facts.is_empty() || select_facts.is_empty() || button_facts.len() < 2 {
            let ev = sub.recv().await.expect("panel subscription").event;
            if ev.kind != EventKind::Fact || ev.path.as_str() != "/panel-sse/hall-panel" {
                continue;
            }
            match ev.schema.as_str() {
                "number@1" => number_facts.push(ev.payload),
                "select@1" => select_facts.push(ev.payload),
                "button@1" => button_facts.push((ev.id, ev.payload)),
                _ => {}
            }
        }
    }).await.expect("waiting for panel facts");

    assert_eq!(number_facts[0]["value"], json!(42));
    assert_eq!(select_facts[0]["option"], json!("night"));
    assert_eq!(button_facts.len(), 2);
    assert_eq!(button_facts[0].1, json!({ "action": "single", "button": 1 }));
    assert_eq!(button_facts[1].1, json!({ "action": "single", "button": 1 }));
    assert_ne!(
        button_facts[0].0, button_facts[1].0,
        "two identical button presses must publish distinct Fact events"
    );

    drop(ev_tx);
    daemon.shutdown().await.expect("the hub stops");
}

#[test]
fn missing_folder_for_saved_plugin_logs_plain_warning_and_records_problem() {
    for other_plugin in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        if other_plugin {
            install(dir.path(), "nuki", "port = 8080", "port = 8080");
        }
        let plugins = wrath_daemon::plugins::Plugins::new(dir.path(), None);
        let saved = PluginSettings { enabled: true, ..Default::default() };
        std::fs::create_dir(dir.path().join("plugin-settings")).unwrap();
        std::fs::write(dir.path().join("plugin-settings/missing-light.json"), serde_json::to_vec(&saved).unwrap()).unwrap();
        let log = dir.path().join("warnings");
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(std::fs::File::create(&log).unwrap())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            plugins.scan(&|_| false);
            plugins.scan(&|_| false);
        });
        assert!(plugins.refused()["missing-light"].contains("missing"));
        let logs = std::fs::read_to_string(log).unwrap();
        let warning = "the saved plugin missing-light was not loaded because its folder is missing";
        assert_eq!(logs.matches(warning).count(), 1, "{logs}");
    }
}

#[path = "../../wrath-plugin-host/tests/support/oauth.rs"]
mod oauth;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oauth_grants_stay_in_the_vault_and_only_the_owner_can_open_the_gate_directly() {
    use std::sync::atomic::Ordering::SeqCst;
    use wrath_core::{BusAction, GrantEffect, GrantTarget, SchemaPattern};
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let dir = tempfile::tempdir().unwrap();
    let (origin, cloud) = oauth::start().await;
    install(dir.path(), "ecobee", oauth::ECOBEE, &origin);
    install(dir.path(), "came-connect", oauth::CAME, &origin);
    let options = DaemonOptions {
        plugin_network: Some(PluginNetwork {
            lan_ranges: vec!["127.0.0.0/8".into()],
            bind: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
        }),
        ..DaemonOptions::default()
    };
    let daemon = DaemonRuntime::start_with_options(hub_config(dir.path()), options)
        .await
        .unwrap();
    let api = Api {
        client: reqwest::Client::new(),
        addr: daemon.http_addr(),
    };
    let store = daemon.vault_store().unwrap();
    let gate = "/came-connect/d-42";
    for (id, path, values, keys) in [
        (
            "ecobee",
            "/ecobee/d-101",
            json!({"api_key":"test-key","refresh_token":"test-initial"}),
            vec!["refresh_token"],
        ),
        (
            "came-connect",
            gate,
            json!({"client_id":"app","client_secret":"private","username":"tester","password":"test-password"}),
            vec!["client_secret", "password"],
        ),
    ] {
        let route = format!("/v1/integrations/{id}");
        let (status, added) = api
            .call(
                ROOT_TOKEN,
                reqwest::Method::POST,
                &route,
                Some(json!({"values":values})),
            )
            .await;
        assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");
        api.device(path).await;
        let principal = PrincipalId::new(format!("/adapters/{id}")).unwrap();
        let access = store.get(&principal, OAUTH_ACCESS).unwrap().unwrap();
        assert_eq!(access.metadata.allowed_hosts, ["127.0.0.1"]);
        let settings = api.get(&format!("{route}/settings")).await;
        for key in keys {
            assert_eq!(settings["secrets"][key]["saved"], true);
            assert!(settings["values"].get(key).is_none());
            assert!(
                store.get(&principal, key).unwrap().is_none(),
                "no separate injectable input"
            );
        }
        let kept =
            std::fs::read_to_string(dir.path().join(format!("integrations/{id}.toml"))).unwrap();
        let devices = api.get("/v1/devices").await.to_string();
        for secret in [
            "test-password",
            "private",
            "test-initial",
            "test-rotated",
            "test-access",
            "test-fresh",
        ] {
            assert!(
                !kept.contains(secret)
                    && !settings.to_string().contains(secret)
                    && !devices.contains(secret)
            );
        }
    }
    api.device("/ecobee/d-101-rs-1").await;
    let (kind, body) = api
        .request(
            ROOT_TOKEN,
            "/ecobee/d-101",
            "thermostat@1",
            json!({"target_celsius":21.5}),
        )
        .await;
    assert_eq!(kind, "response", "{body}");

    let cover = SchemaName::parse("cover@1").unwrap();
    assert_eq!(
        daemon.bus().schemas().get(&cover).unwrap().safety,
        SafetyClass::Critical
    );
    let thing = daemon
        .bus()
        .paths()
        .resolve(&wrath_core::Path::new(gate).unwrap())
        .unwrap();
    for (principal, action) in [
        (PrincipalId::root(), BusAction::Request),
        (
            PrincipalId::new("/adapters/came-connect").unwrap(),
            BusAction::Receive,
        ),
    ] {
        assert!(daemon
            .bus()
            .grants()
            .list_for_principal(&principal)
            .iter()
            .any(|g| g.action == action
                && g.target == GrantTarget::Thing(thing)
                && g.schema == SchemaPattern::Exact(cover.clone())
                && g.effect == GrantEffect::Allow));
    }
    let bridge = PrincipalId::new("/adapters/homekit").unwrap();
    let pins = daemon.bus().grants().list_for_principal(&bridge);
    for (action, effect) in [(BusAction::Receive, GrantEffect::Allow), (BusAction::Request, GrantEffect::Ask)] {
        assert!(pins.iter().any(|g| g.target == GrantTarget::Thing(thing)
            && g.schema.matches(&cover) && g.action == action && g.effect == effect));
    }
    let agent = mint(&daemon, "assistant", PrincipalRole::Agent);
    let (kind, body) = api
        .request(&agent, gate, "cover@1", json!({"action":"open"}))
        .await;
    assert_eq!(kind, "http 403 Forbidden", "{body}");
    assert_eq!(body["error"]["code"], "not_allowed");
    assert_eq!(cloud.gate_command.load(SeqCst), 0);
    let (kind, body) = api
        .request(ROOT_TOKEN, gate, "cover@1", json!({"action":"open"}))
        .await;
    assert_eq!(kind, "response", "{body}");
    assert_eq!(cloud.gate_command.load(SeqCst), 3);
    // Rebuilding the supervised adapter must reuse the sealed rotation, never the form.
    for enabled in [false, true] {
        let (status, body) = api
            .call(
                ROOT_TOKEN,
                reqwest::Method::PATCH,
                "/v1/integrations/came-connect",
                Some(json!({"enabled":enabled})),
            )
            .await;
        assert!(status.is_success(), "{body}");
    }
    api.device(gate).await;
    let (kind, body) = api
        .request(ROOT_TOKEN, gate, "cover@1", json!({"action":"stop"}))
        .await;
    assert_eq!(kind, "response", "{body}");
    assert_eq!(cloud.gate_command.load(SeqCst), 129);
    assert_eq!(cloud.codes.load(SeqCst), 1);
    assert_eq!(cloud.refreshes.load(SeqCst), 2);

    for id in ["ecobee", "came-connect"] {
        let principal = PrincipalId::new(format!("/adapters/{id}")).unwrap();
        let bundle = format!("__oauth_bundle:{OAUTH_ACCESS}");
        assert_eq!(
            store
                .get(&principal, OAUTH_ACCESS)
                .unwrap()
                .unwrap()
                .value
                .as_str()
                .unwrap(),
            "test-fresh"
        );
        assert!(store.get(&principal, &bundle).unwrap().is_some());
        let (status, body) = api
            .call(
                ROOT_TOKEN,
                reqwest::Method::DELETE,
                &format!("/v1/integrations/{id}"),
                None,
            )
            .await;
        assert!(status.is_success(), "{body}");
        for key in [OAUTH_ACCESS, &bundle] {
            assert!(store.get(&principal, key).unwrap().is_none());
        }
    }
    daemon.shutdown().await.unwrap();
}

/// Drops `examples/plugins/ring` into the hub's plugins folder with both of its addresses moved
/// to the loopback service (Ring's token service lives at a second one), and its history read
/// every `poll_secs`.
fn install_ring(data_dir: &FsPath, origin: &str, poll_secs: u32) {
    install(data_dir, "ring", oauth::RING_API, origin);
    let manifest = data_dir.join("plugins/ring/plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let every = "[poll]\nevery_secs = 20";
    assert!(text.contains(oauth::RING_OAUTH) && text.contains(every));
    let text = text
        .replace(oauth::RING_OAUTH, origin)
        .replace(every, &format!("[poll]\nevery_secs = {poll_secs}"));
    std::fs::write(&manifest, text).unwrap();
}

/// Ring is added with a refresh token and the hardware id it belongs to. The token becomes a
/// grant only the hub can use, the hardware id is held for Ring's address alone, and both
/// leave the vault when the plugin is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ring_grant_and_hardware_id_stay_in_the_vault_and_leave_with_the_plugin() {
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let dir = tempfile::tempdir().unwrap();
    let (origin, _cloud) = oauth::start().await;
    install_ring(dir.path(), &origin, 20);
    let options = DaemonOptions {
        plugin_network: Some(PluginNetwork {
            lan_ranges: vec!["127.0.0.0/8".into()],
            bind: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
        }),
        ..DaemonOptions::default()
    };
    let daemon = DaemonRuntime::start_with_options(hub_config(dir.path()), options)
        .await
        .unwrap();
    let api = Api {
        client: reqwest::Client::new(),
        addr: daemon.http_addr(),
    };
    let store = daemon.vault_store().unwrap();

    let (status, added) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::POST,
            "/v1/integrations/ring",
            Some(json!({"values":{"refresh_token":"ring-initial","hardware_id":"test-hardware"}})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");
    api.device("/ring/d-7001").await;

    let principal = PrincipalId::new("/adapters/ring").unwrap();
    let bundle = format!("__oauth_bundle:{OAUTH_ACCESS}");
    let access = store.get(&principal, OAUTH_ACCESS).unwrap().unwrap();
    assert_eq!(access.metadata.allowed_hosts, ["127.0.0.1"]);
    assert!(store.get(&principal, &bundle).unwrap().is_some());
    assert!(
        store.get(&principal, "refresh_token").unwrap().is_none(),
        "the refresh token is no separate injectable input"
    );
    let hardware = store.get(&principal, "hardware_id").unwrap().unwrap();
    assert_eq!(hardware.metadata.allowed_hosts, ["127.0.0.1"]);

    let settings = api.get("/v1/integrations/ring/settings").await;
    for key in ["refresh_token", "hardware_id"] {
        assert_eq!(settings["secrets"][key]["saved"], true, "{settings}");
        assert!(settings["values"].get(key).is_none());
    }
    let kept = std::fs::read_to_string(dir.path().join("integrations/ring.toml")).unwrap();
    let devices = api.get("/v1/devices").await.to_string();
    for secret in [
        "ring-initial",
        "ring-rotated",
        "ring-access",
        "ring-fresh",
        "test-hardware",
    ] {
        assert!(
            !kept.contains(secret)
                && !settings.to_string().contains(secret)
                && !devices.contains(secret),
            "{secret} left the vault"
        );
    }

    let (status, body) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::DELETE,
            "/v1/integrations/ring",
            None,
        )
        .await;
    assert!(status.is_success(), "{body}");
    for key in [OAUTH_ACCESS, bundle.as_str(), "hardware_id"] {
        assert!(
            store.get(&principal, key).unwrap().is_none(),
            "{key} outlived the plugin"
        );
    }
    daemon.shutdown().await.unwrap();
}

/// A hub running the plugin `id` installed in `dir`, signed in from the app with `values`.
async fn oauth_hub(dir: &FsPath, id: &str, values: Value) -> (RunningDaemon, Arc<Api>) {
    let options = DaemonOptions {
        plugin_network: Some(PluginNetwork {
            lan_ranges: vec!["127.0.0.0/8".into()],
            bind: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
        }),
        ..DaemonOptions::default()
    };
    let daemon = DaemonRuntime::start_with_options(hub_config(dir), options)
        .await
        .unwrap();
    let api = Api {
        client: reqwest::Client::new(),
        addr: daemon.http_addr(),
    };
    let (status, added) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::POST,
            &format!("/v1/integrations/{id}"),
            Some(json!({ "values": values })),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");
    (daemon, Arc::new(api))
}

/// The refresh token sealed for the plugin `id` now, if it is signed in at all.
fn sealed_grant(daemon: &RunningDaemon, id: &str) -> Option<String> {
    use wrath_plugin_host::manifest::OAUTH_ACCESS;
    let principal = PrincipalId::new(format!("/adapters/{id}")).unwrap();
    let store = Arc::clone(daemon.vault_store().unwrap());
    let sealed = wrath_adapter_vault::OAuthBroker::disabled(store)
        .load_persisted_bundle(&principal, OAUTH_ACCESS)
        .unwrap()?;
    let grant = sealed.refresh_token.as_ref()?.as_str().unwrap().to_string();
    Some(grant)
}

/// Checks `holds` again and again for as long as a late answer could take to be acted on.
async fn stays(what: &str, holds: impl Fn() -> bool) {
    for _ in 0..40 {
        assert!(holds(), "{what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_oauth_edit_restores_the_rotated_grant() {
    let dir = tempfile::tempdir().unwrap();
    let (origin, _cloud) = oauth::start().await;
    install(dir.path(), "ecobee", oauth::ECOBEE, &origin);
    let values = json!({"api_key":"test-key","refresh_token":"test-initial"});
    let (hub, api) = oauth_hub(dir.path(), "ecobee", values).await;
    api.device("/ecobee/d-101").await;
    let route = "/v1/integrations/ecobee";
    let (status, body) = api.call(ROOT_TOKEN, reqwest::Method::PATCH, route, Some(json!({"enabled":false}))).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(sealed_grant(&hub, "ecobee").as_deref(), Some("test-rotated"));

    let path = dir.path().join("integrations/ecobee.toml");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let change = json!({"values":{"refresh_token":"test-second"}});
    let (status, body) = api.call(ROOT_TOKEN, reqwest::Method::PATCH, route, Some(change)).await;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(sealed_grant(&hub, "ecobee").as_deref(), Some("test-rotated"));
    hub.shutdown().await.unwrap();
}

/// The service retires the plugin's grant and keeps its answer back; the plugin is removed
/// meanwhile. The answer that then arrives belongs to nothing: it must not put the sign-in
/// back in the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_answered_after_the_plugin_was_removed_puts_no_sign_in_back() {
    use std::sync::atomic::Ordering::SeqCst;
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let dir = tempfile::tempdir().unwrap();
    let (origin, cloud) = oauth::start().await;
    install(dir.path(), "ecobee", oauth::ECOBEE, &origin);
    let values = json!({"api_key":"test-key","refresh_token":"test-initial"});
    let (daemon, api) = oauth_hub(dir.path(), "ecobee", values).await;
    api.device("/ecobee/d-101").await;
    assert_eq!(sealed_grant(&daemon, "ecobee").as_deref(), Some("test-rotated"));

    // A request needs a fresh token: the service takes the grant and does not answer yet.
    cloud.rotate_slowly.store(true, SeqCst);
    let waiting = tokio::spawn({
        let api = Arc::clone(&api);
        async move {
            let wanted = json!({"target_celsius":21.5});
            api.request(ROOT_TOKEN, "/ecobee/d-101", "thermostat@1", wanted)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(20), cloud.held.notified())
        .await
        .expect("the grant was never offered");

    let (status, body) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::DELETE,
            "/v1/integrations/ecobee",
            None,
        )
        .await;
    assert!(status.is_success(), "{body}");
    let store = daemon.vault_store().unwrap();
    let principal = PrincipalId::new("/adapters/ecobee").unwrap();
    let gone = || {
        [OAUTH_ACCESS.to_string(), format!("__oauth_bundle:{OAUTH_ACCESS}")]
            .iter()
            .all(|name| store.get(&principal, name).unwrap().is_none())
    };
    assert!(gone(), "removing the plugin left its sign-in in the vault");

    cloud.release.notify_one();
    stays("a late answer put a removed plugin's sign-in back", gone).await;
    let _ = waiting.await;
    assert_eq!(cloud.retired_offered.load(SeqCst), 0);
    let (status, _) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::GET,
            "/v1/integrations/ecobee/settings",
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    daemon.shutdown().await.unwrap();
}

/// The same held answer, while the owner signs the plugin in to another account. The late
/// answer is for the account that was replaced: the new sign-in stays as it was sealed, and
/// the plugin runs on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_answered_after_the_sign_in_was_replaced_keeps_the_new_one() {
    use std::sync::atomic::Ordering::SeqCst;
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let dir = tempfile::tempdir().unwrap();
    let (origin, cloud) = oauth::start().await;
    install(dir.path(), "ecobee", oauth::ECOBEE, &origin);
    let values = json!({"api_key":"test-key","refresh_token":"test-initial"});
    let (daemon, api) = oauth_hub(dir.path(), "ecobee", values).await;
    api.device("/ecobee/d-101").await;

    cloud.rotate_slowly.store(true, SeqCst);
    let waiting = tokio::spawn({
        let api = Arc::clone(&api);
        async move {
            let wanted = json!({"target_celsius":21.5});
            api.request(ROOT_TOKEN, "/ecobee/d-101", "thermostat@1", wanted)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(20), cloud.held.notified())
        .await
        .expect("the grant was never offered");

    // The new sign-in is sealed while the old one's answer is still owed, and only then
    // does the service answer.
    let changing = tokio::spawn({
        let api = Arc::clone(&api);
        async move {
            api.call(
                ROOT_TOKEN,
                reqwest::Method::PATCH,
                "/v1/integrations/ecobee",
                Some(json!({"values":{"refresh_token":"test-second"}})),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(20), async {
        while sealed_grant(&daemon, "ecobee").as_deref() != Some("test-second") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the new sign-in was never sealed");
    assert_eq!(cloud.second_sign_ins.load(SeqCst), 0, "offered beside the answer still owed");
    cloud.release.notify_one();
    let (status, body) = changing.await.unwrap();
    assert!(status.is_success(), "{body}");
    let _ = waiting.await;

    // The plugin, started again, signs in with the new grant once the old answer is dealt
    // with, and reads its thermostat with the token that grant gave it.
    tokio::time::timeout(Duration::from_secs(20), async {
        while cloud.second_sign_ins.load(SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the new sign-in was never used");
    api.device("/ecobee/d-101").await;
    let kept = || sealed_grant(&daemon, "ecobee").as_deref() == Some("test-second-rotated");
    stays("the replaced sign-in's late answer was sealed over the new one", kept).await;
    let store = daemon.vault_store().unwrap();
    let principal = PrincipalId::new("/adapters/ecobee").unwrap();
    let access = store.get(&principal, OAUTH_ACCESS).unwrap().unwrap();
    assert_eq!(access.value.as_str().unwrap(), "test-fresh");
    assert_eq!(cloud.second_sign_ins.load(SeqCst), 1);
    assert_eq!(cloud.retired_offered.load(SeqCst), 0);
    daemon.shutdown().await.unwrap();
}

/// Ring signed in to on a running hub, at the moment its service has taken the refresh token
/// (Ring replaces it at every use) and is keeping its answer back: the first read of the
/// doorbell's history is waiting for it.
async fn ring_with_a_refresh_held(dir: &FsPath) -> (RunningDaemon, Arc<Api>, Arc<oauth::Cloud>) {
    use std::sync::atomic::Ordering::SeqCst;

    let (origin, cloud) = oauth::start().await;
    install_ring(dir, &origin, 1);
    cloud.rotate_slowly.store(true, SeqCst);
    let values = json!({"refresh_token":"ring-initial","hardware_id":"test-hardware"});
    let (daemon, api) = oauth_hub(dir, "ring", values).await;
    tokio::time::timeout(Duration::from_secs(20), cloud.held.notified())
        .await
        .expect("the replaced token was never offered");
    assert_eq!(sealed_grant(&daemon, "ring").as_deref(), Some("ring-rotated"));
    (daemon, api, cloud)
}

/// Ring is removed while its service still owes the answer to a refresh. The answer carries
/// the only token Ring will accept next, and it belongs to nothing any more: neither it nor the
/// hardware id is back in the vault afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ring_refresh_answered_after_ring_was_removed_puts_no_sign_in_back() {
    use std::sync::atomic::Ordering::SeqCst;
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let dir = tempfile::tempdir().unwrap();
    let (daemon, api, cloud) = ring_with_a_refresh_held(dir.path()).await;

    let (status, body) = api
        .call(
            ROOT_TOKEN,
            reqwest::Method::DELETE,
            "/v1/integrations/ring",
            None,
        )
        .await;
    assert!(status.is_success(), "{body}");
    let store = daemon.vault_store().unwrap();
    let principal = PrincipalId::new("/adapters/ring").unwrap();
    let bundle = format!("__oauth_bundle:{OAUTH_ACCESS}");
    let gone = || {
        [OAUTH_ACCESS, bundle.as_str(), "hardware_id"]
            .iter()
            .all(|name| store.get(&principal, name).unwrap().is_none())
    };
    assert!(gone(), "removing Ring left something of it in the vault");

    cloud.release.notify_one();
    stays("a late answer put Ring's sign-in back after it was removed", gone).await;
    assert_eq!(cloud.retired_offered.load(SeqCst), 0);
    daemon.shutdown().await.unwrap();
}

/// The owner signs Ring in with another token while the service still owes the answer to a
/// refresh of the first. The late answer is for the token that was replaced: the new one stays
/// as it was sealed, is the one used next, and the doorbell is read with what it was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ring_refresh_answered_after_its_token_was_replaced_keeps_the_new_one() {
    use std::sync::atomic::Ordering::SeqCst;
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let dir = tempfile::tempdir().unwrap();
    let (daemon, api, cloud) = ring_with_a_refresh_held(dir.path()).await;

    let changing = tokio::spawn({
        let api = Arc::clone(&api);
        async move {
            api.call(
                ROOT_TOKEN,
                reqwest::Method::PATCH,
                "/v1/integrations/ring",
                Some(json!({"values":{"refresh_token":"ring-second"}})),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(20), async {
        while sealed_grant(&daemon, "ring").as_deref() != Some("ring-second") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the new token was never sealed");
    assert_eq!(cloud.second_sign_ins.load(SeqCst), 0, "offered beside the answer still owed");
    cloud.release.notify_one();
    let (status, body) = changing.await.unwrap();
    assert!(status.is_success(), "{body}");

    // The service counts a sign-in before it sends the reply, and the doorbell may
    // already be listed. Reading history requires the freshly sealed access token.
    tokio::time::timeout(Duration::from_secs(20), async {
        while cloud.ring_reads.load(SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the doorbell history was never read with the new token");
    api.device("/ring/d-7001").await;
    let kept = || sealed_grant(&daemon, "ring").as_deref() == Some("ring-second-rotated");
    stays("the replaced token's late answer was sealed over the new one", kept).await;
    let store = daemon.vault_store().unwrap();
    let principal = PrincipalId::new("/adapters/ring").unwrap();
    let access = store.get(&principal, OAUTH_ACCESS).unwrap().unwrap();
    assert_eq!(access.value.as_str().unwrap(), "ring-fresh");
    assert!(store.get(&principal, "hardware_id").unwrap().is_some());
    assert_eq!(cloud.second_sign_ins.load(SeqCst), 1);
    assert_eq!(cloud.retired_offered.load(SeqCst), 0);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn saved_lan_devices_keep_their_names_and_scoped_passwords_across_restarts() {
    use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue};
    let dir = tempfile::tempdir().unwrap();
    let config = hub_config(dir.path());
    let hub = DaemonRuntime::start(config.clone()).await.unwrap();
    let files = dir.path().join("integrations");
    std::fs::create_dir_all(&files).unwrap();
    for (name, ip) in [("porch-light", "192.168.2.2"), ("desk", "192.168.2.3")] {
        hub.vault_store().unwrap().put(SecretEntry::new(
            PrincipalId::new(format!("/adapters/shelly-{name}")).unwrap(),
            format!("shelly-{name}-password"),
            vec![ip.to_owned()], SecretKind::StaticToken,
            SecretValue::from_utf8(format!("fixture-{name}")), None,
        )).unwrap();
    }
    let devices = [
        ("sonoff", "192.168.2.5", "device_id = \"sample\"\nsealed = true", "key", "fixture-sonoff"),
        ("meross", "192.168.2.6", "family = \"outlet\"", "key", "fixture-meross"),
        ("tuya", "192.168.2.7", "device_id = \"sample\"", "local_key", "0123456789abcdef"),
        ("irrigation", "192.168.2.8", "port = 8080", "password", "0123456789abcdef0123456789abcdef"),
        ("solar", "192.168.2.9", "dialect = \"envoy\"", "token", "fixture-envoy"),
    ];
    for (id, ip, extra, field, value) in devices {
        let group = if id == "irrigation" {"controllers"} else {"devices"};
        hub.vault_store().unwrap().put(SecretEntry::new(
            PrincipalId::new(format!("/adapters/{id}-desk")).unwrap(),
            format!("{id}-desk-{field}"),
            vec![ip.to_owned()], SecretKind::StaticToken,
            SecretValue::from_utf8(value.to_owned()), None,
        )).unwrap();
        std::fs::write(files.join(format!("{id}.toml")), format!(r#"
            [{id}]
            enabled = false
            [[{id}.{group}]]
            name = "{id}-desk"
            owned_prefix = "/{id}/desk"
            host = "{ip}"
            secret_handle = "secret://{id}-desk-{field}"
            {extra}
            [device_names]
            "devices.desk" = "Desk"
        "#)).unwrap();
    }
    hub.shutdown().await.unwrap();
    std::fs::write(files.join("shelly.toml"), r#"
        [shelly]
        enabled = false
        [[shelly.devices]]
        name = "shelly-porch-light"
        owned_prefix = "/shelly/porch-light"
        family = "light"
        device_base_url = "https://192.168.2.2"
        secret_handle = "secret://shelly-porch-light-password"
        [[shelly.devices]]
        name = "shelly-desk"
        owned_prefix = "/shelly/desk"
        device_base_url = "https://192.168.2.3"
        secret_handle = "secret://shelly-desk-password"
        [device_names]
        "devices.porch-light" = "Porch light"
        "devices.desk" = "Desk"
    "#).unwrap();
    std::fs::write(files.join("tplink.toml"), r#"
        [tplink]
        enabled = false
        [[tplink.devices]]
        name = "tplink-kettle"
        owned_prefix = "/tplink/kettle"
        host = "192.168.2.4"
        transport = "kasa"
        [device_names]
        "devices.kettle" = "Kettle"
    "#).unwrap();
    for _ in 0..2 {
        let hub = DaemonRuntime::start(config.clone()).await.unwrap();
        let api = Api { client: reqwest::Client::new(), addr: hub.http_addr() };
        let settings = api.get("/v1/integrations/shelly/settings").await;
        assert_eq!(settings["values"]["devices"][0]["name"], "Porch light", "{settings}");
        assert_eq!(settings["enabled"], false);
        assert!(!settings.to_string().contains("fixture-"));
        let owner = PrincipalId::new("/adapters/shelly").unwrap();
        for (name, ip) in [("porch-light", "192.168.2.2"), ("desk", "192.168.2.3")] {
            let slot = format!("devices.{name}.password");
            assert_eq!(settings["secrets"][&slot]["saved"], true, "{settings}");
            let entry = hub.vault_store().unwrap().get(&owner, &slot).unwrap().unwrap();
            assert_eq!(entry.metadata.allowed_hosts, [ip]);
            assert_eq!(entry.value.as_bytes(), format!("fixture-{name}").as_bytes());
        }
        let saved = std::fs::read_to_string(files.join("shelly.toml")).unwrap();
        assert!(!saved.contains("fixture-") && saved.contains("secret://devices.desk.password"));
        let mut values = settings["values"].clone();
        values["devices"][0]["host"] = json!("192.168.2.7");
        let (status, _) = api.call(ROOT_TOKEN, reqwest::Method::PATCH, "/v1/integrations/shelly",
            Some(json!({"values":values}))).await;
        assert_eq!(status, reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        let kasa = api.get("/v1/integrations/kasa/settings").await;
        assert_eq!(kasa["values"]["devices"][0]["name"], "Kettle");
        assert_eq!(kasa["values"]["tcp"], true);
        assert!(!files.join("tplink.toml").exists());
        for (id, ip, _, field, value) in devices {
            let slot = format!("devices.desk.{field}");
            let settings = api.get(&format!("/v1/integrations/{id}/settings")).await;
            assert_eq!(settings["values"]["devices"][0]["name"], "Desk", "{settings}");
            assert_eq!(settings["secrets"][&slot]["saved"], true, "{settings}");
            assert!(!settings.to_string().contains("fixture-"));
            let owner = PrincipalId::new(format!("/adapters/{id}")).unwrap();
            let entry = hub.vault_store().unwrap().get(&owner, &slot).unwrap().unwrap();
            assert_eq!(entry.metadata.allowed_hosts, [ip]);
            assert_eq!(entry.value.as_bytes(), value.as_bytes());
        }
        assert_eq!(wrath_daemon::managed::kept_copies(dir.path()).len(), 7);
        hub.shutdown().await.unwrap();
    }
}

#[test]
fn old_lan_tables_translate_without_overwriting_new_settings() {
    let parsed = DaemonConfig::from_toml_str(r#"
        [shelly]
        enabled = true
        devices = [{ owned_prefix = "/shelly/hall", device_base_url = "http://192.168.1.7" }]
        [vault]
        enabled = true
        [wled]
        enabled = true
        devices = [{ owned_prefix = "/wled/shelf", device_base_url = "http://192.168.1.10" }]
        [lifx]
        enabled = true
        static_targets = ["192.168.1.11:56700"]
        lights = [{id = "desk", target = "192.168.1.11:56700"}]
        [ups]
        enabled = true
        targets = ["192.168.1.12:3493"]
        [sonoff]
        enabled = true
        devices = [{ name = "lamp", host = "192.168.1.13", device_id = "a123", dimmer = true }]
        [meross]
        enabled = true
        devices = [{ name = "strip", host = "192.168.1.14", family = "outlet", secret_handle = "secret://old" }]
        [hvac]
        enabled = true
        controllers = [{ name = "hall", host = "192.168.1.15", kind = "venstar" }]
        [irrigation]
        enabled = true
        controllers = [{ name = "yard", host = "192.168.1.16", max_run_secs = 900, secret_handle = "secret://old" }]
        [solar]
        enabled = true
        devices = [{ name = "roof", host = "192.168.1.17", dialect = "sunspec", unit_id = 2 }]
        [tuya]
        enabled = true
        devices = [{ name = "plug", device_id = "test", host = "192.168.1.18", version = "3.5", secret_handle = "secret://old" }]
        [vacuum]
        enabled = true
        robots = [{ name = "robot", device_base_url = "http://192.168.1.19" }]
        [wiz]
        enabled = true
        static_targets = ["192.168.1.8:38899"]
        lights = [{id = "porch", target = "192.168.1.8:38899"}]
        [govee]
        enabled = true
        [integrations.govee]
        enabled = false
        [tplink]
        enabled = true
        devices = [{transport = "klap", host = "192.168.1.9", secret_handle = "secret://old"}]
    "#).unwrap();
    use wrath_daemon::driver::IntegrationDriver;
    let settings = parsed.integrations;
    let dir = tempfile::tempdir().unwrap();
    let plugins = wrath_daemon::plugins::Plugins::new(dir.path(), None);
    for id in ["wled", "lifx", "sonoff", "meross", "ups", "tuya", "irrigation", "solar", "hvac", "vacuum"] {
        let plugin = plugins.get(id).unwrap();
        assert_eq!(plugin.spec().controls_devices, !matches!(id,"ups" | "solar"), "{id} watch-only policy");
        plugin.validate(&settings[id]).unwrap_or_else(|err| panic!("{id}: {err}"));
        let mut public = settings[id].clone();
        let group = if id == "lifx" { "lights" } else { "devices" };
        public.fields[group][0]["host"] = json!("8.8.8.8");
        assert!(plugin.validate(&public).is_err(), "{id} accepted public address");
    }
    assert_eq!(settings["tuya"].fields["devices.plug.local_key"], "secret://devices.plug.local_key");
    assert_eq!(settings["irrigation"].fields["devices.yard.password"], "secret://devices.yard.password");
    assert_eq!(settings["irrigation"].fields["devices"][0]["max_run_secs"], 900);
    assert_eq!(settings["solar"].fields["devices"][0]["unit_id"], 2);
    let mut missing = settings["meross"].clone();
    missing.fields.remove("devices.strip.key");
    assert!(plugins.get("meross").unwrap().validate(&missing).is_err());
    assert_eq!(settings["shelly"].fields["devices"][0]["host"], "192.168.1.7");
    assert_eq!(settings["wiz"].fields["lights"], json!([{"name":"porch","host":"192.168.1.8"}]));
    assert_eq!(settings["wled"].fields["devices"][0], json!({"name":"shelf","host":"192.168.1.10"}));
    assert_eq!(settings["lifx"].fields["lights"], json!([{"name":"desk","host":"192.168.1.11"}]));
    assert_eq!(settings["ups"].fields["devices"][0]["host"], "192.168.1.12");
    assert_eq!(settings["sonoff"].fields["devices"][0]["dimmer"], true);
    assert_eq!(settings["meross"].fields["devices.strip.key"], "secret://devices.strip.key");
    assert_eq!(settings["meross"].fields["devices"][0]["family"], "outlet");
    assert!(!settings["govee"].enabled);
    assert!(!settings["kasa"].enabled);
    assert!(!Value::Object(settings["kasa"].fields.clone()).to_string().contains("secret://"));
}

#[tokio::test]
async fn failed_plugin_edit_restores_cleared_replaced_and_new_keys() {
    let dir = tempfile::tempdir().unwrap();
    let hub = DaemonRuntime::start(hub_config(dir.path())).await.unwrap();
    let api = Api { client: reqwest::Client::new(), addr: hub.http_addr() };
    let route = "/v1/integrations/notify";
    let channel = |name: &str, secret: &str| json!({
        "name": name, "kind": "webhook", "url": "http://192.168.1.7/events", "secret": secret
    });
    let add = json!({"values":{"channels":[channel("door", "first"), channel("hall", "second")]}});
    let (status, body) = api.call(ROOT_TOKEN, reqwest::Method::POST, route, Some(add)).await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{body}");

    let path = dir.path().join("integrations/notify.toml");
    let original = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let change = json!({
        "clear_secrets":["channels.door.secret"],
        "values":{"channels":[{"name":"door","kind":"mock"}, channel("hall","replacement"), channel("yard","new")]}
    });
    let (status, body) = api.call(ROOT_TOKEN, reqwest::Method::PATCH, route, Some(change)).await;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"]["code"], "not_kept");
    let vault = hub.vault_store().unwrap();
    let owner = PrincipalId::new("/adapters/notify").unwrap();
    let read = |name| vault.get(&owner, &format!("channels.{name}.secret")).unwrap();
    assert_eq!(read("door").unwrap().value.as_bytes(), b"first");
    assert_eq!(read("hall").unwrap().value.as_bytes(), b"second");
    assert!(read("yard").is_none());
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(path, original).unwrap();
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn removing_a_plugin_deletes_only_the_stored_legacy_handle() {
    use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("integrations/notify.toml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, r#"
        [integrations.notify]
        enabled = false
        "channels.door.secret" = "secret://legacy-signing-key"
        [[integrations.notify.channels]]
        name = "door"
        kind = "webhook"
        url = "http://192.168.1.7/events"
    "#).unwrap();
    std::fs::write(dir.path().join("integrations/unifi.toml"), r#"
        [integrations.unifi]
        enabled = false
        [integrations.unifi.legacy]
        name = "panel"
        secret_handle = "secret://legacy-console"
    "#).unwrap();
    let hub = DaemonRuntime::start(hub_config(dir.path())).await.unwrap();
    let api = Api { client: reqwest::Client::new(), addr: hub.http_addr() };
    let vault = hub.vault_store().unwrap();
    let owner = PrincipalId::new("/adapters/notify").unwrap();
    for name in ["legacy-signing-key", "channels.door.secret"] {
        vault.put(SecretEntry::new(owner.clone(), name, vec![], SecretKind::HmacSigningKey,
            SecretValue::from_utf8("fixture"), None)).unwrap();
    }
    let state = dir.path().join("plugin-state/notify.json");
    std::fs::create_dir_all(&state).unwrap();
    let (status, body) = api.call(ROOT_TOKEN, reqwest::Method::DELETE, "/v1/integrations/notify", None).await;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(vault.get(&owner, "legacy-signing-key").unwrap().is_some());
    assert!(path.is_file());
    std::fs::remove_dir(&state).unwrap();
    let (status, body) = api.call(ROOT_TOKEN, reqwest::Method::DELETE, "/v1/integrations/notify", None).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert!(vault.get(&owner, "legacy-signing-key").unwrap().is_none());
    assert!(vault.get(&owner, "channels.door.secret").unwrap().is_some());

    // Local settings can retain both an old adapter name and an old secret name.
    let panel = PrincipalId::new("/adapters/panel").unwrap();
    vault.put(SecretEntry::new(panel.clone(), "legacy-console", vec![], SecretKind::StaticToken,
        SecretValue::from_utf8("fixture"), None)).unwrap();
    let (status, body) = api.call(ROOT_TOKEN, reqwest::Method::DELETE, "/v1/integrations/unifi", None).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert!(vault.get(&panel, "legacy-console").unwrap().is_none());
    hub.shutdown().await.unwrap();
}

#[tokio::test]
async fn old_notification_form_upgrades_its_signing_key_and_keeps_the_default_channel() {
    use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};
    let dir = tempfile::tempdir().unwrap();
    let owner = PrincipalId::new("/adapters/notify").unwrap();
    {
        let store = VaultStore::encrypted_file(dir.path().join("vault.bin"), VAULT_KEY.as_bytes()).unwrap();
        store.put(SecretEntry::new(owner.clone(), "notify-door-secret", vec![],
            SecretKind::StaticToken, SecretValue::from_utf8("old signing key"), None)).unwrap();
    }
    let path = dir.path().join("integrations/notify.toml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, r#"
        [notify]
        enabled = true
        default_channel = "alerts"
        allowed_cidrs = ["192.168.1.7/32"]
        [[notify.channels]]
        name = "door"
        kind = "webhook"
        url = "http://192.168.1.7/events"
        secret_handle = "secret://notify-door-secret"
        [[notify.channels]]
        name = "alerts"
        kind = "mock"
    "#).unwrap();
    for _ in 0..2 {
        let hub = DaemonRuntime::start(hub_config(dir.path())).await.unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("secret://channels.door.secret"), "{saved}");
        assert!(!saved.contains("old signing key"));
        let entry = hub.vault_store().unwrap().get(&owner, "channels.door.secret").unwrap().unwrap();
        assert_eq!(entry.metadata.allowed_hosts, ["192.168.1.7"]);
        assert_eq!(entry.metadata.kind, SecretKind::HmacSigningKey);
        let api = Api { client: reqwest::Client::new(), addr: hub.http_addr() };
        api.device("/notify/send").await;
        api.device("/notify/channels/door").await;
        let (kind, body) = api.request(ROOT_TOKEN, "/notify/send", "notify.send.request@1",
            json!({"body":"Ready", "channel":"alerts"})).await;
        assert_eq!(kind, "response", "{body}");
        assert!(body.to_string().contains("mock-1"), "{body}");
        hub.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_frigate_stills_follow_the_live_camera_and_stay_out_of_facts() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    const JPEG: &[u8] = &[255, 216, 255, 1, 2, 3, 255, 217];
    let app = Router::new()
        .route(
            "/api/config",
            get(|| async { Json(json!({"cameras":{"front":{"friendly_name":"Porch"}}})) }),
        )
        .route(
            "/api/stats",
            get(|| async { Json(json!({"cameras":{"front":{"detection_fps":0}}})) }),
        )
        .route("/api/events", get(|| async { Json(json!([])) }))
        .route("/api/front/latest.jpg", get(|| async { JPEG }));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config = DaemonConfig::from_toml_str_with_env(
        &format!(
            r#"
        [daemon]
        bind_addr="127.0.0.1:0"
        data_dir="{0}"
        root_token="${{ROOT}}"
        [frigate]
        enabled=true
        [[frigate.sources]]
        name="porch-video"
        owned_prefix="/video"
        backend="frigate"
        host="127.0.0.1"
        allowed_cidrs=["127.0.0.1/32"]
        port={port}
        camera_allowlist=["front"]
    "#,
            dir.path().display()
        ),
        |_| Some(ROOT_TOKEN.to_string()),
    )
    .unwrap();
    let daemon = DaemonRuntime::start(config).await.unwrap();
    let api = Api {
        client: reqwest::Client::new(),
        addr: daemon.http_addr(),
    };
    let camera = "/video/cameras/porch";
    api.device(camera).await;
    let devices = api.get("/v1/devices").await;
    let device = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["path"] == camera)
        .unwrap();
    let id = device["id"].as_str().unwrap();
    assert!(!device.to_string().contains("255,216"));
    let url = format!("http://{}/v1/devices/{id}/snapshot", api.addr);
    assert!(!api
        .client
        .get(&url)
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    for _ in 0..2 {
        let response = api
            .client
            .get(&url)
            .bearer_auth(ROOT_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{device}");
        assert_eq!(response.headers()["content-type"], "image/jpeg");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.bytes().await.unwrap().as_ref(), JPEG);
    }
    daemon.shutdown().await.unwrap();
    server.abort();
}

#[tokio::test]
async fn ocpp_waits_for_the_matching_reply_while_meter_reports_are_arriving() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    let dir = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = DaemonConfig::from_toml_str_with_env(
        &format!(
            r#"
            [daemon]
            bind_addr="127.0.0.1:0"
            data_dir="{0}"
            root_token="${{ROOT}}"
            [ev]
            enabled=true
            [[ev.chargers]]
            name="garage-wallbox"
            owned_prefix="/garage"
            transport="ocpp"
            bind="127.0.0.1"
            port={port}
            allowed_cidrs=["127.0.0.1/32"]
            charge_point_id="fixture"
            max_amps=32
            "#,
            dir.path().display()
        ),
        |_| Some(ROOT_TOKEN.to_string()),
    )
    .unwrap();
    let daemon = DaemonRuntime::start(config).await.unwrap();
    let api = Api {
        client: reqwest::Client::new(),
        addr: daemon.http_addr(),
    };
    let text = |v: Value| Message::Text(v.to_string().into());
    tokio::time::timeout(Duration::from_secs(10), async {
        let (mut socket, response) = loop {
            let mut req = format!("ws://127.0.0.1:{port}/fixture").into_client_request().unwrap();
            req.headers_mut().insert("sec-websocket-protocol", "ocpp1.6".parse().unwrap());
            match tokio_tungstenite::connect_async(req).await {
                Ok(session) => break session,
                Err(tokio_tungstenite::tungstenite::Error::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => tokio::task::yield_now().await,
                Err(e) => panic!("{e}"),
            }
        };
        assert_eq!(response.headers()["sec-websocket-protocol"], "ocpp1.6");
        let frame = |msg: Message| serde_json::from_str::<Value>(msg.to_text().unwrap()).unwrap();
        socket.send(text(json!([2,"start","StartTransaction",{"connectorId":1}]))).await.unwrap();
        let start = frame(socket.next().await.unwrap().unwrap());
        assert_eq!(start[2]["transactionId"], 1);
        let request = api.request(ROOT_TOKEN, "/garage/charger/1", "ev_charger@1", json!({"max_amps":16}));
        tokio::pin!(request);
        let charger = async {
            let call = frame(socket.next().await.unwrap().unwrap());
            assert_eq!(call[2], "SetChargingProfile");
            let profile = &call[3]["csChargingProfiles"];
            assert_eq!(profile["transactionId"], 1);
            assert_eq!(profile["chargingSchedule"]["chargingSchedulePeriod"][0]["limit"], 16);
            socket.send(text(json!([2,"m","MeterValues",{"connectorId":1,"meterValue":[{"sampledValue":[{"measurand":"Current.Import","value":"16"}]}]}]))).await.unwrap();
            assert_eq!(frame(socket.next().await.unwrap().unwrap()), json!([3,"m",{}]));
            socket.send(text(json!([3,call[1],{"status":"Accepted"}]))).await.unwrap();
        };
        tokio::select! {
            result = &mut request => panic!("request ended before the reply: {result:?}"),
            () = charger => {}
        }
        let (kind, body) = request.await;
        assert_eq!(kind, "response", "{body}");
        assert_eq!(body["outcome"]["payload"]["ok"], true, "{body}");
    }).await.unwrap();
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn saved_frigate_network_and_camera_selection_survive_migration_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let config = hub_config(dir.path());
    let files = dir.path().join("integrations");
    std::fs::create_dir_all(&files).unwrap();
    let file = files.join("frigate.toml");
    std::fs::write(
        &file,
        r#"
        [frigate]
        enabled = false
        [[frigate.sources]]
        name = "frigate-yard"
        owned_prefix = "/frigate/yard"
        backend = "frigate"
        host = "192.168.1.20"
        port = 5001
        channel = 3
        camera_allowlist = ["front","back"]
        allowed_cidrs = ["192.168.1.20/32"]
    "#,
    )
    .unwrap();
    for _ in 0..2 {
        let hub = DaemonRuntime::start(config.clone()).await.unwrap();
        let api = Api {
            client: reqwest::Client::new(),
            addr: hub.http_addr(),
        };
        let settings = api.get("/v1/integrations/frigate/settings").await;
        let row = &settings["values"]["devices"][0];
        assert_eq!(row["port"], 5001, "{settings}");
        assert_eq!(row["channel"], 3);
        assert_eq!(row["camera_allowlist"], "front,back");
        let saved: toml::Table = toml::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(
            saved["integrations"]["frigate"]["allowed_cidrs"]["frigate-yard"][0].as_str(),
            Some("192.168.1.20/32")
        );
        hub.shutdown().await.unwrap();
    }
}
