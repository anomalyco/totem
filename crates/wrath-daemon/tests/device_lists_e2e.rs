//! End to end, for every integration in the catalog that takes a list of devices:
//!
//! - Taking a device off the list, or turning the integration off, leaves nothing of it
//!   listed: no device that stays until the hub restarts and can no longer be controlled.
//! - A password or key saved for a device follows it through a change of any of its other
//!   settings (its name, its address, its type, ...): still saved, still usable at the
//!   device's address, never dropped unless the person removed it.
//!
//! Devices are given addresses in 10.255.255.0/24, where nothing answers, so each integration
//! mounts only what it mounts before it reaches its device.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::{json, Map, Value};
use wrath_core::PrincipalId;
use wrath_daemon::catalog::{self, FieldSpec, Spec};
use wrath_daemon::cert_pin::CertificateLearner;
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonOptions, DaemonRuntime, RunningDaemon};
use wrath_protocol::FieldKind;

const ROOT_TOKEN: &str = "wrath_e2e_root_token_device_lists_01234567";
const VAULT_PASSPHRASE: &str = "wrath-e2e-device-lists-vault-passphrase";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-device-lists-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn load(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "device-lists-e2e"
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
        "WRATH_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    })
    .expect("fixture config")
}

/// A printer always shows the same certificate.
struct FixedCertificate;

#[async_trait]
impl CertificateLearner for FixedCertificate {
    async fn learn(&self, _host: &str, _port: u16, _allowed_cidrs: &[String]) -> Result<String, String> {
        Ok("ab".repeat(32))
    }
}

async fn start(dir: &FsPath) -> RunningDaemon {
    DaemonRuntime::start_with_options(
        load(dir),
        DaemonOptions {
            certificate_learner: Some(Arc::new(FixedCertificate)),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("hub starts")
}

struct Api {
    client: reqwest::Client,
    base: String,
}

impl Api {
    fn new(daemon: &RunningDaemon) -> Self {
        Self {
            client: reqwest::Client::new(),
            base: format!("http://{}", daemon.http_addr()),
        }
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(ROOT_TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let text = response.text().await.expect("body");
        let body = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).expect("json body") };
        (status, body)
    }
}

/// Every integration the app adds with a form that has a list of devices, and that list.
fn list_integrations() -> Vec<(Spec, &'static FieldSpec)> {
    catalog::addable_ids()
        .filter_map(catalog::spec)
        .filter(|spec| !spec.paired())
        .filter_map(|spec| {
            let group = spec.fields.iter().find(|field| field.kind == FieldKind::Group)?;
            Some((spec, group))
        })
        .collect()
}

/// A valid value for every field of the form outside the list, as a person would fill it in.
fn top_level_values(spec: &Spec) -> Map<String, Value> {
    let mut values = Map::new();
    for field in spec.fields.iter().filter(|field| field.kind != FieldKind::Group) {
        if let Some(value) = sample(field, 9, "Hub") {
            values.insert(field.key.to_string(), value);
        }
    }
    values
}

/// One device of `group`, the `n`th, named `name` when the list names its devices.
fn item(group: &FieldSpec, n: u8, name: &str) -> Value {
    let mut item = Map::new();
    for field in group.items {
        if let Some(value) = sample(field, n, name) {
            item.insert(field.key.to_string(), value);
        }
    }
    // A list whose devices come in types takes the type a required secret belongs to, so the
    // secrets below belong to the type chosen.
    for field in group.items.iter().filter(|field| field.kind == FieldKind::Secret) {
        if let Some((select, option)) = field.only_when.filter(|_| field.required) {
            item.insert(select.to_string(), json!(option));
        }
    }
    item.retain(|key, _| {
        group.items.iter().find(|field| field.key == key).is_none_or(|field| {
            field.only_when.is_none_or(|(select, option)| item_option(group, select) == option)
        })
    });
    // A secret sealed with its user name is given with it.
    let users: Vec<&str> = group
        .items
        .iter()
        .filter(|field| item.contains_key(field.key))
        .filter_map(|field| match field.seal {
            catalog::Seal::WithUser(user) => Some(user),
            _ => None,
        })
        .collect();
    for user in users {
        item.insert(user.to_string(), json!(format!("user{n}")));
    }
    Value::Object(item)
}

/// The type [`item`] gives a device for `select`.
fn item_option(group: &FieldSpec, select: &str) -> &'static str {
    group
        .items
        .iter()
        .filter(|field| field.kind == FieldKind::Secret && field.required)
        .find_map(|field| field.only_when.filter(|(on, _)| *on == select).map(|(_, option)| option))
        .or_else(|| {
            group
                .items
                .iter()
                .find(|field| field.key == select)
                .and_then(|field| field.options.first())
                .map(|(value, _)| *value)
        })
        .unwrap_or_default()
}

/// What a person would type into `field` for device `n`; `None` leaves it to its default.
fn sample(field: &FieldSpec, n: u8, name: &str) -> Option<Value> {
    if field.key == "name" {
        return Some(json!(name));
    }
    match field.kind {
        FieldKind::Host => Some(json!(format!("10.255.255.{n}"))),
        FieldKind::Select => field.options.first().map(|(value, _)| json!(value)),
        FieldKind::Secret if field.required => Some(json!(match field.key {
            "local_key" => format!("{n:0>16}"),
            // A printer's access code is 8 letters and numbers.
            "access_code" => format!("code{n:0>4}"),
            _ => format!("secret-{n}"),
        })),
        FieldKind::Text if field.required => Some(json!(match field.key {
            "path" | "glob" => format!("/home/unit{n}"),
            "url" => format!("http://10.255.255.{n}"),
            "speaker_id" => format!("RINCON_{n:0>12}01400"),
            _ => format!("unit{n}"),
        })),
        _ => None,
    }
}

fn slug_of(name: &str) -> String {
    catalog::slug(name).expect("a usable name")
}

/// The things mounted now whose path or owner names `slug`, or every thing owned by one of
/// `id`'s Adapters when `slug` is `None`.
fn mounted(daemon: &RunningDaemon, id: &str, slug: Option<&str>) -> Vec<String> {
    let base = format!("/adapters/{}", id.replace('_', "-"));
    daemon
        .bus()
        .paths()
        .list()
        .into_iter()
        .filter(|record| {
            let owner = record.owner.as_ref().map(PrincipalId::as_str).unwrap_or_default();
            let ours = owner == base || owner.starts_with(&format!("{base}-")) || owner.starts_with(&format!("{base}/"));
            ours && match slug {
                Some(slug) => record.primary_path.as_str().contains(slug) || owner.contains(slug),
                None => true,
            }
        })
        .map(|record| format!("{} (owned by {})", record.primary_path, record.owner.as_ref().map_or("nobody", PrincipalId::as_str)))
        .collect()
}

/// Waits (a few seconds at most) until something naming `slug` is mounted for `id`.
async fn wait_mounted(daemon: &RunningDaemon, id: &str, slug: Option<&str>) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if !mounted(daemon, id, slug).is_empty() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Adds `spec` with two devices on its own hub, takes one off the list, turns it off and
/// removes it. Returns what was left behind, and whether it mounted anything to check.
async fn walk(spec: Spec, group: &'static FieldSpec) -> (Vec<String>, bool) {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    let id = spec.id;
    let mut ghosts = Vec::new();
    let named = group.items.iter().any(|field| field.key == "name");
    let (alpha, bravo) = ("Alpha unit", "Bravo unit");
    let mut values = top_level_values(&spec);
    values.insert(group.key.to_string(), json!([item(group, 1, alpha), item(group, 2, bravo)]));
    let (status, body) = api
        .call(reqwest::Method::POST, &format!("/v1/integrations/{id}"), Some(json!({ "values": values })))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{id} could not be added: {body}");

    let bravo_slug = slug_of(bravo);
    let wanted = named.then_some(bravo_slug.as_str());
    let checked = wait_mounted(&daemon, id, wanted).await;
    if checked {
        // A list that names its devices: the one taken off is gone right away.
        if named {
            let mut values = top_level_values(&spec);
            values.insert(group.key.to_string(), json!([item(group, 1, alpha)]));
            let (status, body) = api
                .call(reqwest::Method::PATCH, &format!("/v1/integrations/{id}"), Some(json!({ "values": values })))
                .await;
            assert_eq!(status, StatusCode::OK, "{id} could not be changed: {body}");
            let left = mounted(&daemon, id, Some(&bravo_slug));
            if !left.is_empty() {
                ghosts.push(format!("{id}: removed device still mounted at {left:?}"));
            }
        }
        // Turned off, it lists nothing at all.
        let (status, body) = api
            .call(reqwest::Method::PATCH, &format!("/v1/integrations/{id}"), Some(json!({ "enabled": false })))
            .await;
        assert_eq!(status, StatusCode::OK, "{id} could not be turned off: {body}");
        let left = mounted(&daemon, id, None);
        if !left.is_empty() {
            ghosts.push(format!("{id}: turned off but still mounted at {left:?}"));
        }
    }

    let (status, body) = api.call(reqwest::Method::DELETE, &format!("/v1/integrations/{id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{id} could not be removed: {body}");
    let left = mounted(&daemon, id, None);
    if !left.is_empty() {
        ghosts.push(format!("{id}: removed but still mounted at {left:?}"));
    }
    daemon.shutdown().await.expect("clean shutdown");
    (ghosts, checked)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_integration_leaves_a_removed_or_turned_off_device_listed() {
    let walks: Vec<_> = list_integrations()
        .into_iter()
        .map(|(spec, group)| {
            let id = spec.id;
            (id, tokio::spawn(walk(spec, group)))
        })
        .collect();
    let mut ghosts = Vec::new();
    let mut checked = Vec::new();
    for (id, walk) in walks {
        let (left, mounted_something) = walk.await.unwrap_or_else(|err| panic!("{id}: {err}"));
        ghosts.extend(left);
        if mounted_something {
            checked.push(id);
        }
    }
    assert!(ghosts.is_empty(), "devices left behind:\n{}", ghosts.join("\n"));
    // Not vacuous: the integrations that mount before they reach a device were walked.
    for id in ["helpers", "shelly", "camera"] {
        assert!(checked.contains(&id), "{id} mounted nothing; walked {checked:?}");
    }
}

/// What the vault holds at `key`'s place for integration `id`, and the addresses it may be
/// used at, read with the hub stopped.
fn sealed_at(dir: &FsPath, id: &str, key: &str) -> Option<(Vec<u8>, Vec<String>)> {
    let target = catalog::secret_target(id, key).expect("a vault place");
    let vault = wrath_adapter_vault::VaultStore::encrypted_file(dir.join("vault.bin"), VAULT_PASSPHRASE.as_bytes())
        .expect("vault opens");
    vault
        .get(&PrincipalId::new(&target.owner).expect("owner"), &target.name)
        .expect("vault reads")
        .map(|entry| (entry.value.as_bytes().to_vec(), entry.metadata.allowed_hosts.clone()))
}

/// Another valid value for `field`, as a person would change it to, or `None` when the
/// field cannot change on its own: a user name sealed with its password is changed with it,
/// and a type a saved secret does not belong to would drop that secret by design.
fn changed_value(group: &FieldSpec, field: &FieldSpec, now: &Value, secrets: &[&FieldSpec]) -> Option<Value> {
    if field.feeds_secret || field.kind == FieldKind::Secret {
        return None;
    }
    match field.kind {
        FieldKind::Text if field.key == "name" => Some(json!("Porch unit")),
        FieldKind::Host => Some(json!("10.255.255.77")),
        FieldKind::Number => Some(json!(field.range.map_or(8080.0, |(min, max)| if min <= 8080.0 && 8080.0 <= max { 8080.0 } else { max }))),
        FieldKind::Toggle => Some(json!(!now.as_bool().unwrap_or(false))),
        FieldKind::Select => field
            .options
            .iter()
            .map(|(value, _)| *value)
            .find(|option| {
                Some(*option) != now.as_str()
                    && secrets.iter().all(|secret| secret.only_when.is_none_or(|(on, only)| on != field.key || only == *option))
            })
            .map(|option| json!(option)),
        FieldKind::Text => {
            let text = now.as_str().unwrap_or("unit");
            Some(json!(match field.key {
                "wifi_macs" => "00:11:22:33:44:55".to_string(),
                "url" => "http://10.255.255.1/updated".to_string(),
                "speaker_id" => "RINCON_000000000077".to_string(),
                _ => format!("{text}7"),
            }))
        }
        _ => {
            let _ = group;
            None
        }
    }
}

fn sample_secret(key: &str) -> String {
    match key {
        "local_key" => "0123456789abcdef".to_string(),
        // A printer's access code is 8 letters and numbers.
        "access_code" => "alpha123".to_string(),
        "webhook_secret" => "alpha-location-key-with-32-bytes-or-more".to_string(),
        other => format!("{other}-of-alpha"),
    }
}

/// Adds one device of `spec` with every secret its form takes on its own hub, then changes
/// each of its other settings in turn, the way the app and the command line do (the list as
/// the settings give it, with one value changed, and no secret). Every secret must stay saved
/// and unchanged, and usable at the device's address after the change. Returns what went wrong.
async fn changes_keep_secrets(spec: Spec, group: &'static FieldSpec) -> Vec<String> {
    let id = spec.id;
    let dir = TempDir::new();
    let mut problems = Vec::new();
    let mut first = item(group, 1, "Alpha unit");
    let option = |select: &str| first.get(select).and_then(Value::as_str).map(str::to_string);
    let secrets: Vec<&FieldSpec> = group
        .items
        .iter()
        .filter(|field| field.kind == FieldKind::Secret)
        .filter(|field| field.only_when.is_none_or(|(select, only)| option(select).as_deref() == Some(only)))
        .collect();
    for field in &secrets {
        let value = sample_secret(field.key);
        first[field.key] = json!(value);
        if let catalog::Seal::WithUser(user) = field.seal {
            first[user] = json!("alpha-user");
        }
    }
    // A camera signs in with a user name and its password.
    if group.items.iter().any(|field| field.key == "username" && !field.feeds_secret && field.kind == FieldKind::Text) {
        first["username"] = json!("alpha-user");
    }
    let mut values = top_level_values(&spec);
    values.insert(group.key.to_string(), json!([first, item(group, 2, "Bravo unit")]));
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    let (status, body) = api
        .call(reqwest::Method::POST, &format!("/v1/integrations/{id}"), Some(json!({ "values": values })))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{id} could not be added: {body}");
    let (_, settings) = api.call(reqwest::Method::GET, &format!("/v1/integrations/{id}/settings"), None).await;
    let device = settings["values"][group.key][0]["id"].as_str().unwrap_or_else(|| panic!("{id}: no id in {settings}")).to_string();
    let key = |field: &str| format!("{}.{device}.{field}", group.key);
    let mut changed = Vec::new();
    for field in group.items {
        let (_, settings) = api.call(reqwest::Method::GET, &format!("/v1/integrations/{id}/settings"), None).await;
        let mut list = settings["values"][group.key].clone();
        let now = list[0].get(field.key).cloned().unwrap_or(Value::Null);
        let Some(value) = changed_value(group, field, &now, &secrets) else {
            continue;
        };
        list[0][field.key] = value;
        if id == "notify" && field.key == "kind" {
            list[0].as_object_mut().unwrap().remove("topic");
        }
        let (status, body) = api
            .call(reqwest::Method::PATCH, &format!("/v1/integrations/{id}"), Some(json!({ "values": { group.key: list } })))
            .await;
        // An option belonging to another type (such as MQTT on an Envoy) must be
        // refused by name and leave the same saved secrets in place.
        if id == "notify" && matches!(field.key, "kind" | "topic" | "url") {
            // A saved token must never follow a changed destination.
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {body}");
            assert_eq!(body["error"]["field"], "channels.0.secret");
        } else if field.only_when.is_some_and(|(select, option)| item_option(group, select) != option) {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{id}: {body}");
            assert_eq!(body["error"]["field"], format!("{}.0.{}", group.key, field.key));
        } else if status != StatusCode::OK {
            problems.push(format!("{id}: changing {} was refused: {body}", field.key));
            continue;
        } else {
            changed.push(field.key);
        }
        let (_, settings) = api.call(reqwest::Method::GET, &format!("/v1/integrations/{id}/settings"), None).await;
        for secret in &secrets {
            if settings["secrets"][key(secret.key)]["saved"] != json!(true) {
                problems.push(format!("{id}: {} shows as not saved after changing {}: {settings}", secret.key, field.key));
            }
        }
    }
    let (_, settings) = api.call(reqwest::Method::GET, &format!("/v1/integrations/{id}/settings"), None).await;
    let host = settings["values"][group.key][0]["host"].as_str().map(str::to_string);
    daemon.shutdown().await.expect("clean shutdown");
    let has_host = group.items.iter().any(|field| field.key == "host");
    if !changed.contains(&"name") || (has_host && !changed.contains(&"host")) {
        problems.push(format!("{id}: only {changed:?} were changed"));
    }
    for secret in &secrets {
        let wanted = sample_secret(secret.key);
        match sealed_at(&dir.0, id, &key(secret.key)) {
            None => problems.push(format!("{id}: {} is gone from the vault", secret.key)),
            Some((value, hosts)) => {
                let value = String::from_utf8_lossy(&value).to_string();
                if !value.contains(&wanted) && !matches!(secret.seal, catalog::Seal::Md5Hex) {
                    problems.push(format!("{id}: {} changed in the vault", secret.key));
                }
                if let Some(host) = &host {
                    if !hosts.iter().any(|allowed| allowed == host) {
                        problems.push(format!("{id}: {} may only be used at {hosts:?}, not at the device's address {host}", secret.key));
                    }
                }
            }
        }
    }
    problems
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_secret_follows_its_device_through_every_change() {
    let walks: Vec<_> = list_integrations()
        .into_iter()
        .filter(|(_, group)| {
            group.items.iter().any(|field| field.key == "name")
                && group.items.iter().any(|field| field.kind == FieldKind::Secret)
        })
        .map(|(spec, group)| (spec.id, tokio::spawn(changes_keep_secrets(spec, group))))
        .collect();
    let mut problems = Vec::new();
    let mut walked = Vec::new();
    for (id, walk) in walks {
        problems.extend(walk.await.unwrap_or_else(|err| panic!("{id}: {err}")));
        walked.push(id);
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for id in ["shelly", "camera", "tuya", "irrigation", "tplink", "frigate", "tv", "solar"] {
        assert!(walked.contains(&id), "{id} was not walked: {walked:?}");
    }
}
