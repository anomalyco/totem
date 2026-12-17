//! Apple Home and Genie Aladdin Connect garage doors, on a real hub.
//!
//! A garage door is a protected device (`docs/security.md`): a family member's request waits for
//! the owner, and nothing a person did not decide moves it. Apple Home is not a person: it is the
//! `/adapters/homekit` bridge, and it has no household role. So:
//!
//! - by default the hub never gives Apple Home a grant pinned to an Aladdin door that lets it send a
//!   `cover@1` request (a pinned `Allow` would outrank the approval Apple Home's writes need):
//!   the only request grant pinned to a door for Apple Home is an `Ask`. It may still read the
//!   door, so the Home app shows it;
//! - by default an Apple Home write to an Aladdin door waits for the owner's approval, and the door's cloud
//!   gets no command until the owner says yes (here they say no, and it never does);
//! - with direct control enabled, a paired controller can close a door in scope;
//! - a door the hub found in the account, not one named in `initial_doors`, gets exactly the
//!   access a configured door has: the owner opens it directly, a family member asks first.
//!
//! The Aladdin cloud is a small local server that demands the bearer token the hub's own vault
//! holds; everything else (vault, tokens, approvals, the HTTP API, the bridge) is the hub's own.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;
use wrath_adapter_homekit::mapper::{hap_uuid, HapAccessoryJson};
use wrath_adapter_homekit::{ControllerIdentity, HapControllerClient};
use wrath_adapter_state::PrincipalRole;
use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};
use wrath_core::{
    BusAction, CoreError, Event, EventKind, GrantEffect, GrantTarget, Origin, Path, PrincipalId,
    SchemaName, SchemaPattern, ThingId,
};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_homekit_critical_0123";
const VAULT_PASSPHRASE: &str = "wrath-e2e-homekit-critical-vault";
const CLOUD_TOKEN: &str = "aladdin-homekit-critical-bearer-777";
const ALADDIN: &str = "/adapters/aladdin";
const HOMEKIT: &str = "/adapters/homekit";
/// Named in `initial_doors`.
const CONFIGURED: &str = "/aladdin/doors/bay-1";
/// Only in the account: the hub finds it on its first poll.
const DISCOVERED: &str = "/aladdin/doors/bay-2";

/// How many 20 ms waits a test allows for something the hub does on its own.
const PATIENCE: usize = 500;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-homekit-critical-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn p(raw: &str) -> Path {
    Path::new(raw).expect("valid test path")
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).expect("valid test principal")
}

fn cover() -> SchemaName {
    SchemaName::parse("cover@1").expect("valid schema")
}

// ---------------------------------------------------------------------------------------------
// The Aladdin cloud: two doors, a bearer token, and a record of every command it got.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Cloud {
    doors: Arc<Mutex<BTreeMap<String, String>>>,
    commands: Arc<Mutex<Vec<(String, String)>>>,
}

impl Cloud {
    fn commands_for(&self, door: &str) -> usize {
        self.commands
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| id == door)
            .count()
    }
}

fn authorized(headers: &HeaderMap) -> bool {
    let expected = format!("Bearer {CLOUD_TOKEN}");
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(expected.as_str())
}

async fn list_doors(
    State(cloud): State<Cloud>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let doors: Vec<Value> = cloud
        .doors
        .lock()
        .unwrap()
        .iter()
        .map(|(id, state)| json!({ "id": id, "state": state }))
        .collect();
    Ok(Json(json!({ "doors": doors })))
}

async fn door_command(
    State(cloud): State<Cloud>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(command): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if !authorized(&headers) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let action = command
        .get("action")
        .and_then(Value::as_str)
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_string();
    let next = match action.as_str() {
        "open" => "open",
        "close" => "closed",
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let mut doors = cloud.doors.lock().unwrap();
    if !doors.contains_key(&id) {
        return Err(StatusCode::NOT_FOUND);
    }
    doors.insert(id.clone(), next.to_string());
    drop(doors);
    cloud.commands.lock().unwrap().push((id.clone(), action));
    Ok(Json(json!({ "id": id, "state": next })))
}

async fn start_cloud() -> (String, Cloud) {
    let cloud = Cloud::default();
    {
        let mut doors = cloud.doors.lock().unwrap();
        doors.insert("bay-1".to_string(), "closed".to_string());
        doors.insert("bay-2".to_string(), "closed".to_string());
    }
    let app = Router::new()
        .route("/v1/doors", get(list_doors))
        .route("/v1/doors/{id}/command", post(door_command))
        .with_state(cloud.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the cloud binds a loopback port");
    let addr = listener.local_addr().expect("the cloud's address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), cloud)
}

// ---------------------------------------------------------------------------------------------
// The hub: Apple Home and Aladdin both on, the cloud token sealed in its vault.
// ---------------------------------------------------------------------------------------------

fn env(name: &str) -> Option<String> {
    match name {
        "WRATH_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "WRATH_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    }
}

fn hub_config(dir: &FsPath, cloud_url: &str, bridge: &str) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "wrath-homekit-critical"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[homekit]
enabled = true
bind_addr = "127.0.0.1:0"
advertise_mdns = false
{bridge}

[clock]
enabled = true
[[clock.schedules]]
name = "minute"
interval_ms = 60000

[aladdin]
enabled = true
api_mode = "legacy_rest"
api_base_url = "{cloud_url}"
secret_handle = "secret://aladdin_oauth"
initial_doors = ["bay-1"]
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, env).expect("fixture configuration")
}

/// Seals the cloud token for the Aladdin integration before the hub opens its vault.
fn seal_cloud_token(dir: &FsPath) {
    let vault = VaultStore::encrypted_file(dir.join("vault.bin"), VAULT_PASSPHRASE.as_bytes())
        .expect("the vault opens");
    vault
        .put(SecretEntry::new(
            principal(ALADDIN),
            "aladdin_oauth",
            vec!["127.0.0.1".to_string()],
            SecretKind::CloudToken,
            SecretValue::from_utf8(CLOUD_TOKEN),
            None,
        ))
        .expect("the cloud token is sealed");
}

async fn start_hub(dir: &FsPath, direct: Option<(SocketAddr, String)>) -> (RunningDaemon, Cloud) {
    let (cloud_url, cloud) = start_cloud().await;
    seal_cloud_token(dir);
    let config = match direct {
        Some((addr, code)) => {
            let settings = format!("allow_critical_control = true\nscope = \"{CONFIGURED}\"");
            let mut config = hub_config(dir, &cloud_url, &settings);
            let bridge = config.homekit.as_mut().unwrap();
            bridge.bind_addr = addr;
            bridge.setup_code = code;
            config
        }
        None => hub_config(dir, &cloud_url, ""),
    };
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("the hub starts with Apple Home and Aladdin on");
    for adapter in ["homekit", "aladdin"] {
        assert!(
            daemon.enabled_adapters().contains(&adapter),
            "{adapter} is running: {:?}",
            daemon.enabled_adapters()
        );
    }
    (daemon, cloud)
}

/// Waits until the hub has mounted `path` and pinned the Aladdin integration's own access to
/// it, the last thing it does for a door; returns the door's id.
async fn door_ready(daemon: &RunningDaemon, path: &str) -> ThingId {
    let aladdin = principal(ALADDIN);
    for _ in 0..PATIENCE {
        if let Some(tid) = daemon.bus().paths().resolve(&p(path)) {
            let pinned = daemon
                .bus()
                .grants()
                .list_for_principal(&aladdin)
                .iter()
                .any(|grant| {
                    grant.action == BusAction::Emit
                        && grant.target == GrantTarget::Thing(tid)
                        && grant.effect == GrantEffect::Allow
                });
            if pinned {
                return tid;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the hub never mounted and pinned {path}");
}

/// The owner, in the tables below.
const OWNER: &str = "owner";

/// Every grant `who` holds that is pinned to the door `tid` for `action` on `cover@1`.
fn pins(daemon: &RunningDaemon, who: &str, tid: ThingId, action: BusAction) -> Vec<GrantEffect> {
    let who = if who == OWNER {
        PrincipalId::root()
    } else {
        principal(who)
    };
    daemon
        .bus()
        .grants()
        .list_for_principal(&who)
        .iter()
        .filter(|grant| {
            grant.action == action
                && grant.target == GrantTarget::Thing(tid)
                && grant.schema == SchemaPattern::Exact(cover())
        })
        .map(|grant| grant.effect)
        .collect()
}

fn mint(daemon: &RunningDaemon, name: &str, role: PrincipalRole) -> String {
    daemon
        .state_store()
        .mint_principal(principal(&format!("/principals/{name}")), role, name)
        .expect("token minted")
        .bearer_token
}

/// `POST /v1/requests`; returns the outcome's kind (`response` or `rejection`) and the body.
async fn request(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    path: &str,
    action: &str,
) -> (String, Value) {
    let response = client
        .post(format!("http://{addr}/v1/requests"))
        .bearer_auth(token)
        .json(&json!({
            "path": path,
            "schema": "cover@1",
            "payload": { "action": action },
            "deadline_ms": 15_000,
        }))
        .send()
        .await
        .expect("POST /v1/requests");
    let status = response.status();
    let body: Value = response.json().await.expect("JSON body");
    let kind = body
        .pointer("/outcome/kind/type")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("http {status}"));
    (kind, body)
}

async fn approvals(client: &reqwest::Client, addr: SocketAddr) -> Vec<Value> {
    let body: Value = client
        .get(format!("http://{addr}/v1/approvals"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/approvals")
        .json()
        .await
        .expect("approvals JSON");
    body["approvals"].as_array().cloned().unwrap_or_default()
}

/// Waits until the owner sees an approval for `path`, and returns it.
async fn waiting_approval(client: &reqwest::Client, addr: SocketAddr, path: &str) -> Value {
    for _ in 0..PATIENCE {
        if let Some(found) = approvals(client, addr)
            .await
            .into_iter()
            .find(|approval| approval["device_path"] == json!(path))
        {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no approval for {path} was ever listed");
}

async fn answer(
    client: &reqwest::Client,
    addr: SocketAddr,
    approval: &Value,
    approved: bool,
) -> reqwest::StatusCode {
    client
        .post(format!(
            "http://{addr}/v1/approvals/{}",
            approval["id"].as_str().expect("approval id")
        ))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({
            "correlation_id": approval["correlation_id"],
            "payload_hash": approval["payload_hash"],
            "expires_at": approval["expires_at"],
            "approved": approved,
        }))
        .send()
        .await
        .expect("POST /v1/approvals/{id}")
        .status()
}

/// What the bridge does with a `TargetDoorState` write: a `cover@1` request on the door, sent
/// as `/adapters/homekit` (the bridge's own principal). It runs on its own task, since a write
/// that needs the owner waits until they answer.
fn apple_home_write(
    daemon: &RunningDaemon,
    tid: ThingId,
    path: &'static str,
) -> JoinHandle<Result<Event, CoreError>> {
    let bus = Arc::clone(daemon.bus());
    let write = Event::request(
        tid,
        p(path),
        cover(),
        json!({ "action": "open" }),
        15_000,
        principal(HOMEKIT),
        Origin::Adapter,
    );
    tokio::spawn(async move { bus.request(write).await })
}

fn is_denied(event: &Event) -> bool {
    matches!(event.kind, EventKind::Rejection { .. })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apple_home_never_opens_an_aladdin_door_without_the_owner() {
    let dir = TempDir::new();
    let (daemon, cloud) = start_hub(&dir.0, None).await;
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();

    for (which, path, door) in [
        ("configured", CONFIGURED, "bay-1"),
        ("discovered", DISCOVERED, "bay-2"),
    ] {
        let tid = door_ready(&daemon, path).await;

        // The grant table: Apple Home may read the door, and holds no pinned grant to send it a
        // request (a pinned Allow would outrank the approval its writes need).
        assert_eq!(
            pins(&daemon, HOMEKIT, tid, BusAction::Receive),
            vec![GrantEffect::Allow],
            "Apple Home reads the {which} door"
        );
        let requests: Vec<GrantEffect> = daemon
            .bus()
            .grants()
            .list_for_principal(&principal(HOMEKIT))
            .iter()
            .filter(|grant| {
                grant.action == BusAction::Request && grant.target == GrantTarget::Thing(tid)
            })
            .map(|grant| grant.effect)
            .collect();
        assert_eq!(
            requests,
            vec![GrantEffect::Ask],
            "Apple Home's only request grant pinned to the {which} door is an Ask"
        );
        assert!(
            !daemon
                .bus()
                .grants()
                .list_for_principal(&principal(HOMEKIT))
                .iter()
                .any(|grant| grant.action == BusAction::Request
                    && grant.effect == GrantEffect::Allow
                    && grant.target.is_thing_pinned()),
            "Apple Home holds no Thing-pinned request Allow anywhere"
        );

        // The decision: Apple Home's write waits for the owner, the cloud hears nothing.
        let held = apple_home_write(&daemon, tid, path);
        let approval = waiting_approval(&client, addr, path).await;
        assert_eq!(
            cloud.commands_for(door),
            0,
            "the {which} door moved before the owner answered Apple Home's write"
        );
        assert!(
            answer(&client, addr, &approval, false).await.is_success(),
            "the owner says no"
        );
        let outcome = held
            .await
            .expect("the write finishes")
            .expect("the bus answers Apple Home's write");
        assert!(
            is_denied(&outcome),
            "a refused Apple Home write is refused: {outcome:?}"
        );
        assert_eq!(
            cloud.commands_for(door),
            0,
            "the {which} door never got Apple Home's command"
        );
    }

    // Approving one is what moves it: the person deciding is the owner, not Apple Home.
    let tid = door_ready(&daemon, CONFIGURED).await;
    let held = apple_home_write(&daemon, tid, CONFIGURED);
    let approval = waiting_approval(&client, addr, CONFIGURED).await;
    assert_eq!(cloud.commands_for("bay-1"), 0);
    assert!(answer(&client, addr, &approval, true).await.is_success());
    let outcome = held.await.expect("the write finishes").expect("answered");
    assert!(
        matches!(outcome.kind, EventKind::Response { .. }),
        "an approved Apple Home write reaches the door: {outcome:?}"
    );
    assert_eq!(cloud.commands_for("bay-1"), 1);

    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apple_home_closes_a_door_directly_only_after_opt_in() {
    let dir = TempDir::new();
    let addr = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let code = wrath_daemon::homekit_setup::generate_setup_code().unwrap();
    let (daemon, cloud) = start_hub(&dir.0, Some((addr, code.clone()))).await;
    let client = reqwest::Client::new();
    let http = daemon.http_addr();
    let door = door_ready(&daemon, CONFIGURED).await;
    let other = door_ready(&daemon, DISCOVERED).await;
    assert_eq!(
        pins(&daemon, HOMEKIT, door, BusAction::Request),
        vec![GrantEffect::Allow]
    );
    let grants = daemon
        .bus()
        .grants()
        .list_for_principal(&principal(HOMEKIT));
    assert!(grants.iter().any(|grant| {
        grant.action == BusAction::Request
            && grant.schema == SchemaPattern::Family(cover().family().to_string())
            && matches!(&grant.target, GrantTarget::PathGlob(scope) if scope.as_str() == CONFIGURED)
            && grant.effect == GrantEffect::Allow
    }), "the scoped manifest also permits direct control");
    assert!(
        !grants.iter().any(|grant| {
            grant.target == GrantTarget::Thing(other)
                && grant.action == BusAction::Request
                && grant.effect == GrantEffect::Allow
        }),
        "a door outside the bridge scope stays protected"
    );
    assert_eq!(
        request(&client, http, ROOT_TOKEN, CONFIGURED, "open")
            .await
            .0,
        "response"
    );
    assert_eq!(
        daemon.bus().retained_event(door, &cover()).unwrap().payload["state"],
        "open"
    );

    let identity = ControllerIdentity::generate(b"controller");
    let mut home = HapControllerClient::connect(addr, identity).await.unwrap();
    home.pair_setup(&code).await.unwrap();
    home.pair_verify().await.unwrap();
    let (status, mut body) = home.get_accessories().await.unwrap();
    assert_eq!(status, 200);
    let accessories: Vec<HapAccessoryJson> =
        serde_json::from_value(body["accessories"].take()).unwrap();
    let target = hap_uuid::full_uuid(hap_uuid::TARGET_DOOR_STATE);
    let (aid, iid) = accessories
        .iter()
        .find_map(|accessory| {
            accessory
                .services
                .iter()
                .flat_map(|service| &service.characteristics)
                .find(|ch| ch.hap_type == target)
                .map(|ch| (accessory.aid, ch.iid))
        })
        .expect("TargetDoorState is visible");

    let (status, _) = home.prepare_timed_write(5_000, 1).await.unwrap();
    assert_eq!(status, 200);
    let close = json!({"characteristics": [{"aid": aid, "iid": iid, "value": 1, "pid": 1}]});
    let (status, body) =
        tokio::time::timeout(Duration::from_secs(5), home.put_characteristics(&close))
            .await
            .expect("the write does not wait for approval")
            .unwrap();
    assert_eq!(status, 204, "{body:?}");
    assert!(approvals(&client, http).await.is_empty());
    assert_eq!(cloud.commands_for("bay-1"), 2);
    let fact = daemon
        .bus()
        .retained_event(door, &cover())
        .expect("door reported its state");
    assert_eq!(fact.payload["state"], "closed");
    daemon.shutdown().await.expect("the hub stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_door_found_in_the_account_is_protected_like_a_configured_one() {
    let dir = TempDir::new();
    let (daemon, cloud) = start_hub(&dir.0, None).await;
    let client = reqwest::Client::new();
    let addr = daemon.http_addr();

    let configured = door_ready(&daemon, CONFIGURED).await;
    let discovered = door_ready(&daemon, DISCOVERED).await;

    // The same pins on both doors.
    for (which, tid) in [("configured", configured), ("discovered", discovered)] {
        for (who, action) in [
            (ALADDIN, BusAction::Emit),
            (ALADDIN, BusAction::Receive),
            (OWNER, BusAction::Request),
            (OWNER, BusAction::Receive),
            (HOMEKIT, BusAction::Receive),
        ] {
            assert_eq!(
                pins(&daemon, who, tid, action),
                vec![GrantEffect::Allow],
                "{who} {action:?} on the {which} door"
            );
        }
    }

    // The owner opens the discovered door directly.
    let (outcome, body) = request(&client, addr, ROOT_TOKEN, DISCOVERED, "open").await;
    assert_eq!(
        outcome, "response",
        "the owner opens the discovered door: {body}"
    );
    assert_eq!(cloud.commands_for("bay-2"), 1);

    // A family member asks first, and the door waits for the owner.
    let family = mint(&daemon, "family", PrincipalRole::Family);
    let held = {
        let client = client.clone();
        tokio::spawn(async move { request(&client, addr, &family, DISCOVERED, "close").await })
    };
    let approval = waiting_approval(&client, addr, DISCOVERED).await;
    assert_eq!(
        cloud.commands_for("bay-2"),
        1,
        "the discovered door moved before the owner answered a family member"
    );
    assert!(answer(&client, addr, &approval, true).await.is_success());
    let (outcome, body) = held.await.expect("the family request finishes");
    assert_eq!(outcome, "response", "approved family close: {body}");
    assert_eq!(cloud.commands_for("bay-2"), 2);

    // Apple Home on the discovered door: an approval too, never a direct command.
    let held = apple_home_write(&daemon, discovered, DISCOVERED);
    let approval = waiting_approval(&client, addr, DISCOVERED).await;
    assert_eq!(cloud.commands_for("bay-2"), 2);
    assert!(answer(&client, addr, &approval, false).await.is_success());
    let outcome = held.await.expect("finishes").expect("answered");
    assert!(is_denied(&outcome), "{outcome:?}");
    assert_eq!(cloud.commands_for("bay-2"), 2);

    daemon.shutdown().await.expect("the hub stops");
}
