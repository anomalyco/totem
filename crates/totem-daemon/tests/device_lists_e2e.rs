//! End to end, for every integration in the catalog that takes a list of devices:
//!
//! - Taking a device off the list, or turning the integration off, leaves nothing of it
//!   listed: no device that stays until the hub restarts and can no longer be controlled.
//! - Renaming a device keeps the password or key saved for it, and a change never drops a
//!   saved secret the person did not remove.
//!
//! Devices are given addresses in 10.255.255.0/24, where nothing answers, so each integration
//! mounts only what it mounts before it reaches its device.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::{json, Map, Value};
use totem_core::PrincipalId;
use totem_daemon::catalog::{self, FieldSpec, Spec};
use totem_daemon::cert_pin::CertificateLearner;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonOptions, DaemonRuntime, RunningDaemon};
use totem_protocol::FieldKind;

const ROOT_TOKEN: &str = "totem_e2e_root_token_device_lists_01234567";
const VAULT_PASSPHRASE: &str = "totem-e2e-device-lists-vault-passphrase";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-device-lists-e2e-{}", uuid::Uuid::now_v7()));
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
        "TOTEM_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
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
    // A password the form requires is sealed with its user name.
    if item.contains_key("password") && group.items.iter().any(|field| field.key == "username") {
        item.insert("username".to_string(), json!(format!("user{n}")));
    }
    Value::Object(item)
}

/// What a person would type into `field` for device `n`; `None` leaves it to its default.
fn sample(field: &FieldSpec, n: u8, name: &str) -> Option<Value> {
    if field.key == "name" {
        return Some(json!(name));
    }
    match field.kind {
        FieldKind::Host => Some(json!(format!("10.255.255.{n}"))),
        // A list whose devices come in types takes the type whose sign-in is a user name and a
        // password, so the fields below belong to the type chosen.
        FieldKind::Select => field
            .options
            .iter()
            .find(|(value, _)| *value == "reolink")
            .or_else(|| field.options.first())
            .map(|(value, _)| json!(value)),
        FieldKind::Secret if field.required => Some(json!(match field.key {
            "local_key" => format!("{n:0>16}"),
            _ => format!("secret-{n}"),
        })),
        FieldKind::Text if field.required => Some(json!(match field.key {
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

/// What a vault holds at `key`'s place for integration `id`, read with the hub stopped.
fn sealed(dir: &FsPath, id: &str, key: &str) -> Option<Vec<u8>> {
    let target = catalog::secret_target(id, key).expect("a vault place");
    let vault = totem_adapter_vault::VaultStore::encrypted_file(dir.join("vault.bin"), VAULT_PASSPHRASE.as_bytes())
        .expect("vault opens");
    vault
        .get(&PrincipalId::new(&target.owner).expect("owner"), &target.name)
        .expect("vault reads")
        .map(|entry| entry.value.as_bytes().to_vec())
}

/// Renames one device of `spec` on its own hub and checks every secret saved for it moved
/// with it, unchanged. Returns what went wrong.
async fn rename_keeps_secrets(spec: Spec, group: &'static FieldSpec) -> Vec<String> {
    let id = spec.id;
    let dir = TempDir::new();
    let mut problems = Vec::new();
    // Frigate's access token belongs to its other device type, which takes no password.
    let secrets: Vec<&FieldSpec> = group
        .items
        .iter()
        .filter(|field| field.kind == FieldKind::Secret && !(id == "frigate" && field.key == "token"))
        .collect();

    // Add one device with every secret its form takes (and the user name a secret is sealed
    // with), plus a second device that is left alone.
    let mut first = item(group, 1, "Alpha unit");
    for field in &secrets {
        let value = match field.key {
            "local_key" => "0123456789abcdef".to_string(),
            other => format!("{other}-of-alpha"),
        };
        first[field.key] = json!(value);
        if let catalog::Seal::WithUser(user) = field.seal {
            first[user] = json!("alpha-user");
        }
    }
    // A camera signs in with a user name and its password.
    if group.items.iter().any(|field| field.key == "username" && field.kind == FieldKind::Text) {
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
    daemon.shutdown().await.expect("clean shutdown");
    let key = |device: &str, field: &str| format!("{}.{device}.{field}", group.key);
    let before: Vec<Option<Vec<u8>>> = secrets.iter().map(|field| sealed(&dir.0, id, &key("alpha-unit", field.key))).collect();
    assert!(before.iter().all(Option::is_some), "{id}: the secrets were not saved");

    // Rename it in place, the way the app and the command line do, sending no secret.
    let daemon = start(&dir.0).await;
    let api = Api::new(&daemon);
    let (_, settings) = api.call(reqwest::Method::GET, &format!("/v1/integrations/{id}/settings"), None).await;
    let mut list = settings["values"][group.key].clone();
    list[0]["name"] = json!("Porch unit");
    let (status, body) = api
        .call(
            reqwest::Method::PATCH,
            &format!("/v1/integrations/{id}"),
            Some(json!({ "values": { group.key: list } })),
        )
        .await;
    if status != StatusCode::OK {
        problems.push(format!("{id}: the rename was refused: {body}"));
    }
    let (_, settings) = api.call(reqwest::Method::GET, &format!("/v1/integrations/{id}/settings"), None).await;
    for field in &secrets {
        let shown = &settings["secrets"][key("porch-unit", field.key)]["saved"];
        if shown != &json!(true) {
            problems.push(format!("{id}: {} shows as not saved after the rename: {settings}", field.key));
        }
    }
    daemon.shutdown().await.expect("clean shutdown");

    for (field, before) in secrets.iter().zip(before) {
        if sealed(&dir.0, id, &key("porch-unit", field.key)) != before {
            problems.push(format!("{id}: {} did not move with the device", field.key));
        }
        if sealed(&dir.0, id, &key("alpha-unit", field.key)).is_some() {
            problems.push(format!("{id}: the old copy of {} was kept", field.key));
        }
    }
    problems
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renaming_a_device_keeps_every_secret_saved_for_it() {
    let walks: Vec<_> = list_integrations()
        .into_iter()
        .filter(|(_, group)| {
            group.items.iter().any(|field| field.key == "name")
                && group.items.iter().any(|field| field.kind == FieldKind::Secret)
        })
        .map(|(spec, group)| (spec.id, tokio::spawn(rename_keeps_secrets(spec, group))))
        .collect();
    let mut problems = Vec::new();
    let mut walked = Vec::new();
    for (id, walk) in walks {
        problems.extend(walk.await.unwrap_or_else(|err| panic!("{id}: {err}")));
        walked.push(id);
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for id in ["shelly", "camera", "tuya", "irrigation", "tplink", "frigate"] {
        assert!(walked.contains(&id), "{id} was not walked: {walked:?}");
    }
}
