//! For every integration in the catalog that takes a list of named devices, on a real hub: the
//! device list shows each device by the name it was given, exactly as typed ("Café Strip", an
//! Arabic name), never by a name made back up from the id the hub keeps it by ("Cafe Strip",
//! "Strip"). A device made of several parts (channels, a printer's camera) starts with that name.
//!
//! Devices are given addresses in 10.255.255.0/24, where nothing answers, so each integration
//! lists only what it lists before it reaches its device. A device the person entered exists
//! from the moment it is entered, so every one of them is listed, answering or not.
//!
//! And since nothing answers, each integration's status names both devices as they were typed
//! and says what to check, in one sentence.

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

const ROOT_TOKEN: &str = "wrath_e2e_root_token_typed_names_0123456789";
const VAULT_PASSPHRASE: &str = "wrath-e2e-typed-names-vault-passphrase";
/// The names given, as typed: one with an accent, one in Arabic script.
const TYPED: [&str; 2] = ["Café Strip", "غرفة الجلوس"];

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-typed-names-e2e-{}", uuid::Uuid::now_v7()));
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
bus_id = "typed-names-e2e"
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
        DaemonOptions { certificate_learner: Some(Arc::new(FixedCertificate)), ..DaemonOptions::default() },
    )
    .await
    .expect("hub starts")
}

async fn call(daemon: &RunningDaemon, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = reqwest::Client::new()
        .request(method, format!("http://{}{path}", daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("request");
    let status = response.status();
    let text = response.text().await.expect("body");
    (status, if text.is_empty() { Value::Null } else { serde_json::from_str(&text).expect("json body") })
}

/// Every integration the app adds with a list of named devices, and that list.
fn named_lists() -> Vec<(Spec, &'static FieldSpec)> {
    catalog::addable_ids()
        .filter_map(catalog::spec)
        .filter(|spec| !spec.paired())
        .filter_map(|spec| {
            let group = spec.fields.iter().find(|field| field.kind == FieldKind::Group)?;
            group.items.iter().any(|item| item.key == "name").then_some((spec, group))
        })
        .collect()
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
            "url" => format!("http://10.255.255.{n}"),
            "speaker_id" => format!("RINCON_{n:0>12}01400"),
            _ => format!("unit{n}"),
        })),
        _ => None,
    }
}

/// The type a required secret belongs to, so the secrets given belong to the type chosen.
fn item_option(group: &FieldSpec, select: &str) -> &'static str {
    group
        .items
        .iter()
        .filter(|field| field.kind == FieldKind::Secret && field.required)
        .find_map(|field| field.only_when.filter(|(on, _)| *on == select).map(|(_, option)| option))
        .or_else(|| group.items.iter().find(|field| field.key == select).and_then(|field| field.options.first()).map(|(value, _)| *value))
        .unwrap_or_default()
}

fn item(group: &FieldSpec, n: u8, name: &str) -> Value {
    let mut item = Map::new();
    for field in group.items {
        if let Some(value) = sample(field, n, name) {
            item.insert(field.key.to_string(), value);
        }
    }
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

/// The paths mounted now for the device kept as `device_id` by integration `id`.
fn mounted_for(daemon: &RunningDaemon, id: &str, device_id: &str) -> Vec<String> {
    let base = format!("/adapters/{}", id.replace('_', "-"));
    daemon
        .bus()
        .paths()
        .list()
        .into_iter()
        .filter(|record| {
            let owner = record.owner.as_ref().map(PrincipalId::as_str).unwrap_or_default();
            let ours = owner == base || owner.starts_with(&format!("{base}-")) || owner.starts_with(&format!("{base}/"));
            let segment = |text: &str| text.split(['/', '-']).any(|part| part == device_id) || text.contains(&format!("/{device_id}"));
            ours && (segment(record.primary_path.as_str()) || owner.ends_with(device_id))
        })
        .map(|record| record.primary_path.to_string())
        // How the integration reaches the device is not the device.
        .filter(|path| !path.ends_with(&format!("/{}", wrath_adapter_sdk::health::HEALTH_THING_LEAF)))
        .collect()
}

/// Adds `spec` with two devices named as in [`TYPED`] on its own hub; returns each device
/// listed for them with the name the list shows, and the name it should start with.
async fn listed(
    spec: Spec,
    group: &'static FieldSpec,
) -> (Vec<(String, String, &'static str)>, Vec<&'static str>, Option<String>) {
    let dir = TempDir::new();
    let daemon = start(&dir.0).await;
    let id = spec.id;
    let mut values = Map::new();
    for field in spec.fields.iter().filter(|field| field.kind != FieldKind::Group) {
        if let Some(value) = sample(field, 9, "Hub") {
            values.insert(field.key.to_string(), value);
        }
    }
    values.insert(group.key.to_string(), json!([item(group, 1, TYPED[0]), item(group, 2, TYPED[1])]));
    let (status, body) =
        call(&daemon, reqwest::Method::POST, &format!("/v1/integrations/{id}"), Some(json!({ "values": values }))).await;
    assert_eq!(status, StatusCode::CREATED, "{id} could not be added: {body}");
    let (_, settings) = call(&daemon, reqwest::Method::GET, &format!("/v1/integrations/{id}/settings"), None).await;
    let items = settings["values"][group.key].as_array().cloned().unwrap_or_default();
    let ids: Vec<(String, &'static str)> = items
        .iter()
        .filter_map(|item| {
            let typed = TYPED.iter().find(|typed| item["name"] == json!(typed))?;
            Some((item["id"].as_str()?.to_string(), *typed))
        })
        .collect();
    assert_eq!(ids.len(), 2, "{id}: the settings keep both names as typed: {settings}");

    if id == "alarm" && group.key == "users" {
        // PIN users keep their names in settings and must never appear as devices.
        for (user, _) in &ids {
            assert!(mounted_for(&daemon, id, user).is_empty());
        }
        daemon.shutdown().await.expect("clean shutdown");
        return (Vec::new(), Vec::new(), None);
    }

    // What each device mounts before it reaches its device, with whatever it says about itself,
    // a few seconds at most.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let named = |path: &str| {
        let bus = daemon.bus();
        let thing = bus.paths().resolve(&wrath_core::Path::new(path).expect("a path"));
        thing.and_then(|thing| bus.retained_event(thing, &wrath_adapter_sdk::names::name())).is_some()
    };
    let paths: Vec<(String, &'static str)> = loop {
        let paths: Vec<(String, &'static str)> = ids
            .iter()
            .flat_map(|(device_id, typed)| mounted_for(&daemon, id, device_id).into_iter().map(move |path| (path, *typed)))
            .collect();
        let settled = ids.iter().all(|(device_id, _)| !mounted_for(&daemon, id, device_id).is_empty())
            && paths.iter().all(|(path, _)| named(path));
        if settled || tokio::time::Instant::now() >= deadline {
            break paths;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let unlisted: Vec<&'static str> = ids
        .iter()
        .filter(|(device_id, _)| mounted_for(&daemon, id, device_id).is_empty())
        .map(|(_, typed)| *typed)
        .collect();
    let (_, devices) = call(&daemon, reqwest::Method::GET, "/v1/devices", None).await;
    let devices = devices["devices"].as_array().cloned().unwrap_or_default();
    let shown = paths
        .into_iter()
        .filter_map(|(path, typed)| {
            let device = devices.iter().find(|device| device["path"] == json!(path))?;
            Some((path, device["name"].as_str().unwrap_or_default().to_string(), typed))
        })
        .collect();
    // Once its time to answer has passed, what the integration says of devices that do not
    // answer, if anything.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    let said = loop {
        let (_, body) = call(&daemon, reqwest::Method::GET, "/v1/integrations", None).await;
        let status = body["integrations"]
            .as_array()
            .and_then(|list| list.iter().find(|item| item["id"] == json!(id)))
            .cloned()
            .unwrap_or(Value::Null);
        if status["state"] != json!("starting") || tokio::time::Instant::now() >= deadline {
            break status["message"].as_str().map(str::to_string);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    daemon.shutdown().await.expect("clean shutdown");
    (shown, unlisted, said)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_list_integration_lists_its_devices_by_the_names_given() {
    let walks: Vec<_> = named_lists()
        .into_iter()
        .map(|(spec, group)| (spec.id, tokio::spawn(listed(spec, group))))
        .collect();
    let mut wrong = Vec::new();
    let mut checked = Vec::new();
    let mut unlisted = Vec::new();
    let mut unnamed = Vec::new();
    for (id, walk) in walks {
        let (shown, missing, said) = walk.await.unwrap_or_else(|err| panic!("{id}: {err}"));
        // Nothing answers, so the integration names both devices as they were typed, and says
        // what to check.
        if let Some(said) = said {
            let expected = format!(
                "{} and {} are not answering: check that they are switched on and connected to the network, and that their addresses in the integration's settings are right",
                TYPED[0], TYPED[1]
            );
            if said != expected {
                unnamed.push(format!("{id}: {said}"));
            }
        }
        // How the hub reaches a device (its connection status) does not count as listing it.
        if !missing.is_empty() {
            unlisted.push(format!("{id}: {missing:?}"));
        }
        if !shown.is_empty() {
            checked.push(id);
        }
        for (path, name, typed) in shown {
            if !name.starts_with(typed) {
                wrong.push(format!("{id}: {path} is listed as {name:?}, not by the name given ({typed:?})"));
            }
        }
    }
    assert!(wrong.is_empty(), "devices listed by a made-up name:\n{}", wrong.join("\n"));
    assert!(unlisted.is_empty(), "devices entered but not listed until they answer:\n{}", unlisted.join("\n"));
    assert!(unnamed.is_empty(), "integrations that do not name the devices that do not answer:\n{}", unnamed.join("\n"));
    // Not vacuous: the integrations that list devices before they reach them were walked.
    for id in ["helpers", "shelly", "camera", "wled", "lifx"] {
        assert!(checked.contains(&id), "{id} listed nothing; walked {checked:?}");
    }
}
