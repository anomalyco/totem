//! End to end: adding, changing and removing integrations from the app, against a real hub.
//!
//! A hub starts with no integrations. Through the HTTP routes only it adds Sunrise and
//! sunset (a form), pairs a simulated Philips Hue bridge (the link-button pairing, with
//! one missed press first), sees each integration's status fact and a device, restarts and
//! sees them come back, changes and turns one off, and removes them again.
//!
//! The simulated bridge is a [`HuePairer`] that answers like a bridge: "not pressed" the
//! first time, then an application key. Fixture addresses are loopback or RFC 1918.

use std::path::Path as FsPath;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_discovery::schemas::all_discovery_schemas;
use wrath_adapter_discovery::{CatalogMatch, DiscoveryFoundPayload, DiscoveryTransport};
use wrath_adapter_setup::{HueCredentials, HuePairer};
use wrath_adapter_state::PrincipalRole;
use wrath_core::{Event, Origin, Path, PrincipalId};
use wrath_daemon::config::DaemonConfig;
use wrath_daemon::runtime::{DaemonOptions, DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_0123456789abcdef";
const VAULT_PASSPHRASE: &str = "wrath-e2e-vault-passphrase";
const HUE_APPLICATION_KEY: &str = "e2e-app-added-hue-key-4242";

async fn start_minimal(dir: &FsPath) -> RunningDaemon {
    let mut config = load(dir);
    config.vault = None;
    config.clock = None;
    config.flows = Default::default();
    DaemonRuntime::start(config).await.expect("hub starts")
}

/// Announces `payloads` the way the hub's discovery does.
fn announce(daemon: &RunningDaemon, payloads: &[DiscoveryFoundPayload]) {
    for schema in all_discovery_schemas() {
        let _ = daemon.bus().schemas().register(schema);
    }
    let candidates = Path::new("/adapters/discovery/candidates/e2e").unwrap();
    let thing = daemon
        .bus()
        .paths()
        .register(candidates.clone(), all_discovery_schemas().into_iter().map(|s| s.name).collect(), Vec::new())
        .expect("discovery fixture path");
    let discovery = PrincipalId::new("/adapters/discovery").unwrap();
    daemon.bus().grants().register_principal(
        discovery.clone(),
        wrath_core::PrincipalKind::Adapter,
        wrath_core::SubscriberClass::Standard,
    );
    daemon
        .bus()
        .grants()
        .add_grant(wrath_core::Grant::new(
            discovery.clone(),
            wrath_core::BusAction::Emit,
            wrath_core::GrantTarget::PathGlob(wrath_core::PathGlob::new("/adapters/discovery/**").unwrap()),
            wrath_core::SchemaPattern::Any,
            wrath_core::GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .expect("discovery may emit");
    for payload in payloads {
        daemon
            .bus()
            .emit(Event::fact(
                thing,
                candidates.clone(),
                wrath_adapter_discovery::schemas::discovery_found(),
                serde_json::to_value(payload).unwrap(),
                discovery.clone(),
                Origin::Adapter,
            ))
            .expect("announce");
    }
}

fn hue_advert(fingerprint: &str, name: &str, address: &str, seen: chrono::DateTime<Utc>, ttl: i64) -> DiscoveryFoundPayload {
    DiscoveryFoundPayload {
        fingerprint: fingerprint.into(),
        transport: DiscoveryTransport::Mdns,
        scope: if address.starts_with("127.") { "loopback" } else { "lan" }.into(),
        service_type: "_hue._tcp".into(),
        instance_name: name.into(),
        host: None,
        addresses: vec![address.into()],
        port: Some(443),
        location: None,
        properties: Default::default(),
        ttl_secs: 300,
        first_seen: seen,
        last_seen: seen,
        expires_at: seen + chrono::Duration::seconds(ttl),
        matched_adapters: vec![CatalogMatch {
            adapter_id: "wrath-adapter-hue".into(),
            rule_name: "philips-hue".into(),
            display_name: name.into(),
            third_party: false,
        }],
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
fn config_toml(dir: &FsPath) -> String {
    let dir = dir.display();
    format!(
        r#"
[daemon]
bus_id = "admin-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[clock]
enabled = true

[[clock.schedules]]
name = "e2e"
interval_ms = 3600000
emit_on_start = false

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []
"#
    )
}

fn load(dir: &FsPath) -> DaemonConfig {
    DaemonConfig::from_toml_str_with_env(&config_toml(dir), env).expect("fixture config")
}

/// A simulated Hue bridge: the first press is missed, the second one pairs.
struct SimulatedBridge {
    calls: AtomicUsize,
}

#[async_trait]
impl HuePairer for SimulatedBridge {
    async fn pair(
        &self,
        config: wrath_adapter_hue::HuePairingConfig,
        _shutdown: watch::Receiver<bool>,
    ) -> Result<HueCredentials, String> {
        assert!(config.base_url.starts_with("https://127.0.0.1"), "{}", config.base_url);
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err("Hue bridge link button was not pressed before pairing timeout".into());
        }
        Ok(HueCredentials::new(HUE_APPLICATION_KEY, Some("e2e-client-key".into())))
    }
}

async fn start(dir: &FsPath, bridge: &Arc<SimulatedBridge>) -> RunningDaemon {
    DaemonRuntime::start_with_options(
        load(dir),
        DaemonOptions {
            hue_pairer: Some(Arc::clone(bridge) as Arc<dyn HuePairer>),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("hub starts")
}

/// A simulated Hue bridge whose pairing trusted and captured a bridge certificate.
struct CertificateBridge {
    cert_pem: String,
}

#[async_trait]
impl HuePairer for CertificateBridge {
    async fn pair(
        &self,
        config: wrath_adapter_hue::HuePairingConfig,
        _shutdown: watch::Receiver<bool>,
    ) -> Result<HueCredentials, String> {
        assert!(config.base_url.starts_with("https://127.0.0.1"), "{}", config.base_url);
        Ok(HueCredentials::new(HUE_APPLICATION_KEY, None)
            .with_captured_cert_pem(self.cert_pem.clone()))
    }
}

struct Api {
    client: reqwest::Client,
    base: String,
    token: String,
}

impl Api {
    fn new(daemon: &RunningDaemon, token: &str) -> Self {
        Self {
            client: reqwest::Client::new(),
            base: format!("http://{}", daemon.http_addr()),
            token: token.to_string(),
        }
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let text = response.text().await.expect("body");
        let body = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).expect("json body") };
        (status, body)
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.call(reqwest::Method::GET, path, None).await
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(reqwest::Method::POST, path, Some(body)).await
    }

    async fn status_of(&self, id: &str) -> Option<Value> {
        let (status, body) = self.get("/v1/integrations").await;
        assert_eq!(status, StatusCode::OK);
        body["integrations"]
            .as_array()
            .expect("integrations")
            .iter()
            .find(|entry| entry["id"] == id)
            .cloned()
    }

    async fn devices(&self) -> Vec<Value> {
        let (status, body) = self.get("/v1/devices").await;
        assert_eq!(status, StatusCode::OK);
        body["devices"].as_array().cloned().unwrap_or_default()
    }

    async fn found(&self) -> Vec<Value> {
        let (status, body) = self.get("/v1/integrations/found").await;
        assert_eq!(status, StatusCode::OK);
        body["found"].as_array().unwrap().clone()
    }

    async fn one_shelly(&self) -> Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let devices = self.devices().await;
                let mut plugs = devices.into_iter().filter(|d| {
                    d["path"].as_str().is_some_and(|path| path.starts_with("/shelly/"))
                });
                if let (Some(only), None) = (plugs.next(), plugs.next()) {
                    return only;
                }
            }
        }).await.expect("one Shelly device")
    }

    /// Polls a pairing the way the app does, until it leaves `pairing`.
    async fn settle(&self, pairing_id: &str) -> Value {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let (status, body) = self.get(&format!("/v1/integrations/pairing/{pairing_id}")).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                if body["status"] != "pairing" {
                    return body;
                }
            }
        }).await.expect("admin response did not settle")
    }
}

fn catalog_entry<'a>(catalog: &'a Value, id: &str) -> &'a Value {
    catalog["integrations"]
        .as_array()
        .expect("catalog")
        .iter()
        .find(|entry| entry["id"] == id)
        .unwrap_or_else(|| panic!("{id} is in the catalog"))
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn household_forms_start_with_vault_secrets_and_keep_them_on_edit() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = DaemonRuntime::start(load(dir.path())).await.unwrap();
    let api = Api::new(&daemon, ROOT_TOKEN);
    let vault = daemon.vault_store().unwrap();
    let key = "test-location-key-with-32-bytes-or-more";
    for (id, input, secret, slot) in [
        ("energy", json!({"bindings":[{"glob":"/meter/**","role":"solar"}]}), "", ""),
        ("alarm", json!({"users":[{"name":"Resident","pin":"762918"}],"require_pin_to_disarm":true}), "762918", "alarm-resident-pin"),
        ("presence", json!({"people":[{"name":"Resident","webhook_secret":key}],"webhook_bind":"127.0.0.1:0"}), key, "presence-resident-webhook_secret"),
        ("notify", json!({"channels":[{"name":"Alerts","kind":"webhook","url":"http://127.0.0.1:9876/events","secret":"test-alert-key"}]}), "test-alert-key", "notify-alerts-secret"),
    ] {
        let endpoint = format!("/v1/integrations/{id}");
        let (status, response) = api.post(&endpoint, json!({"values":input})).await;
        assert_eq!(status, StatusCode::CREATED, "{id}: {response}");
        assert_eq!(response["integration"]["state"], "running", "{id}: {response}");
        let (_, settings) = api.get(&format!("{endpoint}/settings")).await;
        let (status, changed) = api.call(reqwest::Method::PATCH, &endpoint, Some(json!({"values":settings["values"]}))).await;
        assert_eq!(status, StatusCode::OK, "{id}: {changed}");
        assert_eq!(changed["integration"]["state"], "running", "{id}: {changed}");
        if !slot.is_empty() {
            let text = std::fs::read_to_string(dir.path().join(format!("integrations/{id}.toml"))).unwrap();
            assert!(!text.contains(secret) && !settings.to_string().contains(secret));
            assert!(text.contains(&format!("secret://{slot}")));
            let owner = PrincipalId::new(format!("/adapters/{id}")).unwrap();
            let entry = vault.get(&owner, slot).unwrap().unwrap();
            assert_eq!(entry.value.as_bytes(), secret.as_bytes());
        }
    }
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn add_pair_restart_change_and_remove_integrations_through_the_api() {
    let dir = tempfile::tempdir().unwrap();
    let bridge = Arc::new(SimulatedBridge { calls: AtomicUsize::new(0) });
    let daemon = start(dir.path(), &bridge).await;
    let api = Api::new(&daemon, ROOT_TOKEN);

    // No integrations at all to begin with.
    let (_, listed) = api.get("/v1/integrations").await;
    assert_eq!(listed["integrations"], json!([]));
    let (status, catalog) = api.get("/v1/integrations/catalog").await;
    assert_eq!(status, StatusCode::OK);
    let sun = catalog_entry(&catalog, "sun");
    assert_eq!((sun["add"].as_str(), sun["state"].as_str(), sun["allowed"].as_bool()), (Some("form"), Some("not_added"), Some(true)));
    let hue = catalog_entry(&catalog, "hue");
    assert_eq!(hue["add"], "pairing");
    assert_eq!(hue["steps"][0]["id"], "press_link_button");
    let nest = catalog_entry(&catalog, "nest");
    assert_eq!((nest["connection"].as_str(), nest["allowed"].as_bool()), (Some("cloud"), Some(false)));
    assert!(nest["blocked_reason"].as_str().unwrap().starts_with("Google Nest needs a sign-in"));
    assert!(catalog["integrations"].as_array().unwrap().iter().all(|entry| entry["id"] != "discovery"));

    // A family member's token may not manage integrations (an admin's may, like the owner's).
    let member = daemon
        .state_store()
        .mint_principal(PrincipalId::new("/principals/alice").unwrap(), PrincipalRole::Family, "Alice")
        .expect("member token");
    let as_member = Api::new(&daemon, &member.bearer_token);
    let (status, body) = as_member.get("/v1/integrations/catalog").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "root_only");
    let (status, _) = as_member.post("/v1/integrations/sun", json!({"values":{"latitude":52.37,"longitude":4.9}})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Refusals: one field at a time, in plain words.
    let (status, body) = api.post("/v1/integrations/mqtt", json!({"values":{"host":"8.8.8.8"}})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "host_not_local");
    assert_eq!(body["error"]["field"], "host");
    assert_eq!(body["error"]["message"], "Enter an address on your home network, like 192.168.1.20.");
    let (status, body) = api.post("/v1/integrations/zwave", json!({"values":{"host":"192.168.1.30","server_url":"ws://203.0.113.5:1"}})).await;
    assert_eq!((status, body["error"]["field"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("server_url")));
    let (status, body) = api.post("/v1/integrations/nest", json!({"values":{}})).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("needs_cloud_sign_in")));
    let (status, body) = api.post("/v1/integrations/room_presence", json!({"values":{}})).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("managed_by_config_file")));
    assert!(body["error"]["message"].as_str().unwrap().contains("wrath.toml"));
    let (status, body) = api.post("/v1/integrations/toaster", json!({"values":{}})).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::NOT_FOUND, Some("unknown_integration")));
    assert!(!dir.path().join("integrations/mqtt.toml").exists());

    // Form add: Sunrise and sunset starts right away under supervision.
    let (status, added) = api.post("/v1/integrations/sun", json!({"values":{"latitude":52.37,"longitude":4.9},"found_id":null})).await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    assert_eq!(added["source"], "app");
    assert_eq!(added["integration"]["id"], "sun");
    assert_eq!(added["integration"]["state"], "running");
    let fact = api.status_of("sun").await.expect("status fact for sun");
    assert_eq!(fact["state"], "running");
    assert_eq!(fact["name"], "Sunrise and sunset");
    let saved = std::fs::read_to_string(dir.path().join("integrations/sun.toml")).expect("saved file");
    assert!(saved.contains("[sun]") && saved.contains("latitude = 52.37"));
    let (status, body) = api.post("/v1/integrations/sun", json!({"values":{"latitude":1,"longitude":2}})).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("already_added")));
    let (_, settings) = api.get("/v1/integrations/sun/settings").await;
    assert_eq!(settings, json!({"id":"sun","source":"app","enabled":true,"values":{"latitude":52.37,"longitude":4.9},"secrets":{}}));

    // Found on the network: the hub's discovery announces a bridge; the app sees it.
    let seen = chrono::DateTime::<Utc>::from_timestamp(4_102_444_800, 0).unwrap();
    announce(&daemon, &[
        hue_advert("fp-e2e-hue", "Hall Bridge\u{1b}[31m", "127.0.0.1", seen, 300),
        // A hostile announcement pointing off the home network is never offered.
        hue_advert("fp-e2e-far", "Far Bridge", "203.0.113.7", seen, 300),
    ]);
    let found = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let found = api.found().await;
            if !found.is_empty() { break found; }
        }
    }).await.expect("admin response did not settle");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["integration"], "hue");
    assert_eq!(found[0]["address"], "127.0.0.1");
    assert_eq!(found[0]["name"], "Hall Bridge[31m");
    assert_eq!(found[0]["already_added"], false);
    let found_id = found[0]["found_id"].as_str().unwrap().to_string();

    // Pairing: the hub waits for the button; a missed press goes back to waiting.
    let (status, pairing) = api.post("/v1/integrations/hue/pairing", json!({"values":{},"found_id":found_id})).await;
    assert_eq!(status, StatusCode::CREATED, "{pairing}");
    assert_eq!((pairing["status"].as_str(), pairing["integration"].as_str()), (Some("waiting"), Some("hue")));
    assert_eq!(pairing["step"]["id"], "press_link_button");
    assert_eq!(pairing["error"], Value::Null);
    let pairing_id = pairing["pairing_id"].as_str().unwrap().to_string();
    let (status, body) = api.post("/v1/integrations/hue/pairing", json!({"values":{"host":"127.0.0.1"}})).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("pairing_in_progress")));

    let (status, body) = api.post(&format!("/v1/integrations/pairing/{pairing_id}"), json!({"values":{}})).await;
    assert_eq!((status, body["status"].as_str()), (StatusCode::ACCEPTED, Some("pairing")));
    let missed = api.settle(&pairing_id).await;
    assert_eq!(missed["status"], "waiting");
    assert_eq!(missed["error"]["code"], "button_not_pressed");
    assert_eq!(missed["error"]["message"], "The bridge did not see the button press. Press it, then select Continue within 30 seconds.");
    let (status, _) = api.post(&format!("/v1/integrations/pairing/{pairing_id}"), json!({"values":{}})).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let done = api.settle(&pairing_id).await;
    assert_eq!(done["status"], "done", "{done}");
    assert_eq!(done["integration"]["id"], "hue");
    assert!(done["integration"]["state"].is_string());
    assert_eq!(bridge.calls.load(Ordering::SeqCst), 2);

    // The key lives only in the vault; the saved file holds its handle.
    let hue_file = std::fs::read_to_string(dir.path().join("integrations/hue.toml")).expect("hue file");
    assert!(hue_file.contains("base_url = \"https://127.0.0.1\""));
    assert!(hue_file.contains("application_key = \"secret://adapters/hue/hue.hue.application_key\""));
    assert!(hue_file.contains("allowed_cidrs = [\"127.0.0.1/32\"]"));
    assert!(!hue_file.contains(HUE_APPLICATION_KEY));
    let vault = daemon.vault_store().expect("vault");
    let hue_scope = PrincipalId::new("/adapters/hue").unwrap();
    assert!(vault.get(&hue_scope, "hue.hue.application_key").unwrap().is_some());
    let (_, settings) = api.get("/v1/integrations/hue/settings").await;
    assert_eq!(settings["values"], json!({"host":"127.0.0.1"}));
    assert!(!settings.to_string().contains(HUE_APPLICATION_KEY));
    assert!(api.status_of("hue").await.is_some(), "Hue publishes a status fact");
    let (_, found) = api.get("/v1/integrations/found").await;
    assert_eq!(found["found"][0]["already_added"], true);

    // A device from an app-added integration (Sun is served as a sensor).
    let devices = api.devices().await;
    assert!(devices.iter().any(|device| device["integration"] == "sun" || device["path"].as_str().is_some_and(|path| path.starts_with("/astronomy"))), "{devices:?}");

    daemon.shutdown().await.expect("clean shutdown");

    // Restart: both come back from their saved files.
    let daemon = start(dir.path(), &bridge).await;
    let api = Api::new(&daemon, ROOT_TOKEN);
    assert_eq!(api.status_of("sun").await.expect("sun after restart")["state"], "running");
    assert!(api.status_of("hue").await.is_some(), "hue after restart");
    let (_, catalog) = api.get("/v1/integrations/catalog").await;
    assert_eq!(catalog_entry(&catalog, "sun")["state"], "added");
    assert_eq!(catalog_entry(&catalog, "hue")["state"], "added");

    // An independent backup read cannot accept a hand edit for the running hub.
    let file = dir.path().join("integrations/sun.toml");
    let edited = format!("{saved}# hand edit\n");
    std::fs::write(&file, &edited).unwrap();
    assert_eq!(wrath_daemon::managed::read_files(dir.path()).len(), 2);
    let (_, rooms) = api.get("/v1/rooms").await;
    assert!(rooms["notes"].to_string().contains("changed by hand since"), "{rooms}");

    // Change, then turn off and on again.
    let (status, changed) = api.call(reqwest::Method::PATCH, "/v1/integrations/sun", Some(json!({"values":{"latitude":48.85}}))).await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["integration"]["state"], "running");
    assert!(changed["kept"].is_string());
    let copies = wrath_daemon::managed::kept_copies(dir.path());
    assert_eq!(copies.len(), 1);
    assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), edited);
    let (_, rooms) = api.get("/v1/rooms").await;
    assert!(!rooms["notes"].to_string().contains("changed by hand since"), "{rooms}");
    assert!(std::fs::read_to_string(dir.path().join("integrations/sun.toml")).unwrap().contains("latitude = 48.85"));
    let (status, off) = api.call(reqwest::Method::PATCH, "/v1/integrations/sun", Some(json!({"enabled":false}))).await;
    assert_eq!((status, off["integration"]["state"].as_str()), (StatusCode::OK, Some("stopped")));
    assert_eq!(api.status_of("sun").await.unwrap()["state"], "stopped");
    assert!(std::fs::read_to_string(dir.path().join("integrations/sun.toml")).unwrap().contains("enabled = false"));
    let (status, on) = api.call(reqwest::Method::PATCH, "/v1/integrations/sun", Some(json!({"enabled":true}))).await;
    assert_eq!((status, on["integration"]["state"].as_str()), (StatusCode::OK, Some("running")));

    // Remove: stopped, file and secrets deleted, status gone.
    let (status, removed) = api.call(reqwest::Method::DELETE, "/v1/integrations/sun", None).await;
    assert_eq!((status, removed), (StatusCode::OK, json!({"id":"sun","removed":true})));
    assert!(api.status_of("sun").await.is_none(), "sun's status is gone");
    assert!(!dir.path().join("integrations/sun.toml").exists());
    let left = api.devices().await;
    assert!(
        !left.iter().any(|device| device["integration"] == "sun" || device["path"].as_str().is_some_and(|path| path.starts_with("/astronomy"))),
        "{left:?}"
    );
    let (status, _) = api.call(reqwest::Method::DELETE, "/v1/integrations/hue", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(api.status_of("hue").await.is_none());
    let vault = daemon.vault_store().expect("vault");
    assert!(vault.get(&hue_scope, "hue.hue.application_key").unwrap().is_none());
    assert!(vault.get(&hue_scope, "hue.hue.client_key").unwrap().is_none());
    let (status, body) = api.call(reqwest::Method::DELETE, "/v1/integrations/hue", None).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::NOT_FOUND, Some("unknown_integration")));

    // Nothing secret reached the state database.
    daemon.sync_state().expect("sync");
    let db = std::fs::read(dir.path().join("state.db")).unwrap_or_default();
    assert!(!contains(&db, HUE_APPLICATION_KEY));
    daemon.shutdown().await.expect("clean shutdown");

    // And after another restart nothing comes back.
    let daemon = start(dir.path(), &bridge).await;
    let api = Api::new(&daemon, ROOT_TOKEN);
    let (_, listed) = api.get("/v1/integrations").await;
    assert_eq!(listed["integrations"], json!([]));
    daemon.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn hue_pairing_keeps_the_bridge_certificate_and_starts_pinned() {
    // A real BSB002 presents a certificate from Philips' private CA, so pairing captures the
    // leaf. It must be kept: the adapter refuses to send the application key to an unpinned
    // bridge.
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "001788fffe123456");
    let key_pair = rcgen::KeyPair::generate().expect("generate key");
    let cert = params.self_signed(&key_pair).expect("self-sign bridge cert");
    let cert_pem = cert.pem();
    let bridge = Arc::new(CertificateBridge { cert_pem: cert_pem.clone() });

    let dir = tempfile::tempdir().unwrap();
    let daemon = DaemonRuntime::start_with_options(
        load(dir.path()),
        DaemonOptions {
            hue_pairer: Some(Arc::clone(&bridge) as Arc<dyn HuePairer>),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("hub starts");
    let api = Api::new(&daemon, ROOT_TOKEN);

    let (status, pairing) = api
        .post("/v1/integrations/hue/pairing", json!({"values":{"host":"127.0.0.1"}}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{pairing}");
    let pairing_id = pairing["pairing_id"].as_str().unwrap().to_string();
    let (status, _) = api
        .post(&format!("/v1/integrations/pairing/{pairing_id}"), json!({"values":{}}))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let done = api.settle(&pairing_id).await;
    assert_eq!(done["status"], "done", "{done}");

    // The certificate lives in the vault; the saved section only names it.
    let hue_file = std::fs::read_to_string(dir.path().join("integrations/hue.toml")).expect("hue file");
    assert!(
        hue_file.contains("pinned_ca_secret = \"secret://adapters/hue/hue.hue.bridge_cert_pem\""),
        "{hue_file}"
    );
    assert!(!hue_file.contains("BEGIN CERTIFICATE"), "{hue_file}");
    let vault = daemon.vault_store().expect("vault");
    let hue_scope = PrincipalId::new("/adapters/hue").unwrap();
    let saved = vault
        .get(&hue_scope, "hue.hue.bridge_cert_pem")
        .expect("vault read")
        .expect("the bridge certificate is sealed");
    assert_eq!(
        String::from_utf8(saved.value.as_bytes().to_vec()).expect("pem is text"),
        cert_pem
    );

    // Turning it off and on again rewrites its section from the saved settings; the vault
    // handle must survive that rewrite.
    for enabled in [false, true] {
        let (status, changed) = api
            .call(
                reqwest::Method::PATCH,
                "/v1/integrations/hue",
                Some(json!({"enabled": enabled})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        let rewritten = std::fs::read_to_string(dir.path().join("integrations/hue.toml")).unwrap();
        assert!(
            rewritten.contains(
                "pinned_ca_secret = \"secret://adapters/hue/hue.hue.bridge_cert_pem\""
            ),
            "{rewritten}"
        );
    }

    daemon.shutdown().await.expect("clean shutdown");

    // Point the saved bridge at a port nothing answers on. If the certificate were not read
    // back from the vault, startup would refuse the unpinned bridge instead of retrying it.
    let hue_file = dir.path().join("integrations/hue.toml");
    let edited = std::fs::read_to_string(&hue_file)
        .unwrap()
        .replace("https://127.0.0.1\"", "https://127.0.0.1:1\"");
    assert!(edited.contains("https://127.0.0.1:1\""), "{edited}");
    std::fs::write(&hue_file, edited).unwrap();

    let daemon = DaemonRuntime::start_with_options(
        load(dir.path()),
        DaemonOptions {
            hue_pairer: Some(Arc::clone(&bridge) as Arc<dyn HuePairer>),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("hub starts");
    let api = Api::new(&daemon, ROOT_TOKEN);
    let fact = tokio::time::timeout(Duration::from_secs(20), async {
        let mut board = daemon.integration_watcher();
        board
            .wait_for(|statuses| {
                statuses
                    .get("hue")
                    .is_some_and(|status| status.state == wrath_daemon::integrations::IntegrationState::Retrying)
            })
            .await
            .unwrap();
        loop {
            let fact = api.status_of("hue").await.expect("status fact");
            if fact["state"] == "retrying" {
                break fact;
            }
        }
    })
    .await
    .expect("the pinned bridge must start and retry, not fail certificate validation");
    let message = fact["message"].as_str().unwrap_or_default();
    assert!(!message.contains("pinned_ca_secret"), "{fact}");
    assert!(!message.contains("needs its certificate pinned"), "{fact}");

    // Removing the integration takes the certificate out of the vault with the keys.
    let (status, _) = api.call(reqwest::Method::DELETE, "/v1/integrations/hue", None).await;
    assert_eq!(status, StatusCode::OK);
    let vault = daemon.vault_store().expect("vault");
    for name in [
        "hue.hue.application_key",
        "hue.hue.client_key",
        "hue.hue.bridge_cert_pem",
    ] {
        assert!(
            vault.get(&hue_scope, name).expect("vault read").is_none(),
            "{name} must be deleted with the integration"
        );
    }
    daemon.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn a_hub_set_in_wrath_toml_keeps_control_of_its_sections() {
    let dir = tempfile::tempdir().unwrap();
    // An app-saved file for an integration wrath.toml also sets is ignored.
    std::fs::create_dir_all(dir.path().join("integrations")).unwrap();
    std::fs::write(
        dir.path().join("integrations/sun.toml"),
        "[sun]\nenabled = true\nlatitude = 1.0\nlongitude = 1.0\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("integrations/weather.toml"), "[weather]\nenabled = true\nlatitude = 1.0\nlongitude = 1.0\ncolour = \"red\"\n").unwrap();
    let raw = format!(
        "{}\n[sun]\nenabled = true\nlatitude = 51.5\nlongitude = -0.1\n\n[alarm]\nenabled = true\n",
        config_toml(dir.path())
    );
    let config = DaemonConfig::from_toml_str_with_env(&raw, env).unwrap();
    let daemon = DaemonRuntime::start(config).await.expect("hub starts despite a bad saved file");
    let api = Api::new(&daemon, ROOT_TOKEN);

    let (_, settings) = api.get("/v1/integrations/sun/settings").await;
    assert_eq!(settings["source"], "config_file");
    assert_eq!(settings["values"]["latitude"], json!(51.5));
    let (status, body) = api.call(reqwest::Method::PATCH, "/v1/integrations/sun", Some(json!({"enabled":false}))).await;
    assert_eq!((status, body["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("managed_by_config_file")));
    assert_eq!(body["error"]["message"], "Set up in the hub's wrath.toml file. Change it there, then restart the hub.");
    let (status, _) = api.call(reqwest::Method::DELETE, "/v1/integrations/sun", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, catalog) = api.get("/v1/integrations/catalog").await;
    assert_eq!(catalog_entry(&catalog, "sun")["state"], "added_in_config_file");
    // A form integration configured by hand stays read-only.
    let (status, alarm) = api.get("/v1/integrations/alarm/settings").await;
    assert_eq!(status, StatusCode::OK, "{alarm}");
    assert_eq!((alarm["source"].as_str(), alarm["enabled"].as_bool()), (Some("config_file"), Some(true)), "{alarm}");
    let (status, _) = api.get("/v1/integrations/scheduler/settings").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "one wrath.toml does not set is not added");

    // The unusable saved file marks only Weather failed; the rest of the hub runs.
    let weather = api.status_of("weather").await.expect("weather reports its problem");
    assert_eq!(weather["state"], "failed");
    assert!(weather["message"].as_str().unwrap().starts_with("The settings saved from the app or the wrath command could not be used"));
    assert_eq!(api.status_of("sun").await.unwrap()["state"], "running");
    // Removing it from the app clears it.
    let (status, _) = api.call(reqwest::Method::DELETE, "/v1/integrations/weather", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(api.status_of("weather").await.is_none());
    daemon.shutdown().await.expect("clean shutdown");
}

/// A simulated Lutron Smart Bridge: the first press is missed, the second one pairs.
/// It checks the hub did not need a certificate from the person.
struct SimulatedSmartBridge {
    calls: AtomicUsize,
}

const LUTRON_CA: &str = "-----BEGIN CERTIFICATE-----\nZTJlLWx1dHJvbi1jYQ==\n-----END CERTIFICATE-----\n";
const LUTRON_KEY: &str = "e2e-lutron-client-key-material";

#[async_trait]
impl wrath_adapter_setup::LutronPairer for SimulatedSmartBridge {
    async fn pair(
        &self,
        host: String,
        _server_name: String,
        lap_ca_pem: Vec<u8>,
        _allowed_cidrs: Vec<String>,
        _config: wrath_adapter_lutron::LapPairingConfig,
        _shutdown: watch::Receiver<bool>,
    ) -> Result<wrath_adapter_lutron::LutronPairingBundle, String> {
        assert_eq!(host, "127.0.0.1");
        assert!(lap_ca_pem.is_empty(), "the person never hands the hub a certificate");
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err("operation timed out: waiting for the PhysicalAccess grant".into());
        }
        Ok(wrath_adapter_lutron::LutronPairingBundle {
            bridge_ca_pem: LUTRON_CA.as_bytes().to_vec(),
            client_cert_pem: LUTRON_CA.as_bytes().to_vec(),
            client_key_pem: LUTRON_KEY.as_bytes().to_vec(),
        })
    }
}

#[tokio::test]
async fn a_lutron_bridge_pairs_from_the_app_and_its_certificates_stay_in_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let bridge = Arc::new(SimulatedSmartBridge { calls: AtomicUsize::new(0) });
    let daemon = DaemonRuntime::start_with_options(
        load(dir.path()),
        DaemonOptions {
            lutron_pairer: Some(Arc::clone(&bridge) as Arc<dyn wrath_adapter_setup::LutronPairer>),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("hub starts");
    let api = Api::new(&daemon, ROOT_TOKEN);

    let (_, catalog) = api.get("/v1/integrations/catalog").await;
    let lutron = catalog_entry(&catalog, "lutron");
    assert_eq!((lutron["add"].as_str(), lutron["allowed"].as_bool()), (Some("pairing"), Some(true)));
    assert_eq!(lutron["steps"][0]["id"], "press_pairing_button");
    assert_eq!(lutron["fields"].as_array().map(Vec::len), Some(1), "only the address is asked for");

    let (status, started) = api.post("/v1/integrations/lutron/pairing", json!({"values":{"host":"127.0.0.1"}})).await;
    assert_eq!(status, StatusCode::CREATED, "{started}");
    assert_eq!(started["status"], "waiting");
    let pairing_id = started["pairing_id"].as_str().unwrap().to_string();

    // Missed press: the pairing waits for another one, with a plain explanation.
    let (status, _) = api.post(&format!("/v1/integrations/pairing/{pairing_id}"), json!({"values":{}})).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let missed = api.settle(&pairing_id).await;
    assert_eq!(missed["status"], "waiting", "{missed}");
    assert_eq!(missed["error"]["code"], "button_not_pressed");
    assert!(missed["error"]["message"].as_str().unwrap().starts_with("The Smart Bridge did not see the button press."));

    let (status, _) = api.post(&format!("/v1/integrations/pairing/{pairing_id}"), json!({"values":{}})).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let done = api.settle(&pairing_id).await;
    assert_eq!(done["status"], "done", "{done}");
    assert_eq!(done["integration"]["id"], "lutron");

    let saved = std::fs::read_to_string(dir.path().join("integrations/lutron.toml")).expect("saved file");
    for key in ["ca_cert_secret = \"secret://", "client_cert_secret = \"secret://", "client_key_secret = \"secret://"] {
        assert!(saved.contains(key), "{saved}");
    }
    assert!(!saved.contains("BEGIN CERTIFICATE") && !saved.contains(LUTRON_KEY));
    let (_, settings) = api.get("/v1/integrations/lutron/settings").await;
    assert_eq!(settings["values"], json!({"host":"127.0.0.1"}));
    assert_eq!(settings["secrets"], json!({}));
    let vault = daemon.vault_store().expect("vault");
    let sealed = vault.list_metadata(Some(&PrincipalId::new("/adapters/lutron").unwrap())).expect("list");
    assert_eq!(sealed.len(), 3);

    // Removing it deletes the certificates from the vault too.
    let (status, _) = api.call(reqwest::Method::DELETE, "/v1/integrations/lutron", None).await;
    assert_eq!(status, StatusCode::OK);
    let left = vault.list_metadata(Some(&PrincipalId::new("/adapters/lutron").unwrap())).expect("list");
    assert!(left.is_empty());
    daemon.shutdown().await.expect("clean shutdown");
}

/// Keep the two loopback destinations, but use a port this test owns. The
/// machine running the test may have a service answering on port 80 or 443.
struct SilentShellyPort(tokio::net::TcpSocket);

#[async_trait]
impl wrath_adapter_vault::DnsResolver for SilentShellyPort {
    async fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, wrath_adapter_vault::VaultError> {
        assert!(matches!((host, port), ("127.0.0.1", 80) | ("127.0.0.2", 443)));
        let port = self.0.local_addr().unwrap().port();
        Ok(vec![std::net::SocketAddr::new(host.parse().unwrap(), port)])
    }
}

#[tokio::test]
async fn devices_added_together_that_do_not_answer_read_as_not_working_and_leave_with_it() {
    let dir = tempfile::tempdir().unwrap();
    // Bind without listening so nothing else can take the port during the test.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("0.0.0.0:0".parse().unwrap()).unwrap();
    let daemon = DaemonRuntime::start_with_options(
        load(dir.path()),
        DaemonOptions { shelly_resolver: Some(Arc::new(SilentShellyPort(socket))), ..Default::default() },
    )
    .await
    .expect("hub starts");
    let api = Api::new(&daemon, ROOT_TOKEN);

    let (_, catalog) = api.get("/v1/integrations/catalog").await;
    let shelly = catalog_entry(&catalog, "shelly");
    assert_eq!((shelly["add"].as_str(), shelly["fields"][0]["kind"].as_str()), (Some("form"), Some("group")));
    assert_eq!(shelly["fields"][0]["add_label"], "Add another device");

    // Two devices on loopback addresses where nothing answers.
    let (status, added) = api
        .post(
            "/v1/integrations/shelly",
            json!({"values":{"devices":[
                {"name":"Kitchen","host":"127.0.0.1","family":"switch"},
                {"name":"Porch light","host":"127.0.0.2","family":"light","password":"e2e-shelly-secret"}]}}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");

    let fact = tokio::time::timeout(Duration::from_secs(20), async {
        let mut board = daemon.integration_watcher();
        board.wait_for(|statuses| statuses.get("shelly").is_some_and(|status| {
            status.state == wrath_daemon::integrations::IntegrationState::Retrying
        })).await.unwrap();
        loop {
            let fact = api.status_of("shelly").await.expect("status fact");
            if fact["state"] == "retrying" {
                break fact;
            }
        }
    }).await.expect("never read as not working");
    assert_eq!(
        fact["message"],
        "Kitchen and Porch light are not answering: check that they are switched on and connected to the network, and that their addresses in the integration's settings are right"
    );

    let (_, settings) = api.get("/v1/integrations/shelly/settings").await;
    assert_eq!(settings["values"]["devices"][1]["name"], "Porch light", "the name as typed");
    assert_eq!(settings["values"]["devices"][1]["id"], "porch-light");
    assert_eq!(settings["secrets"], json!({"devices.kitchen.password":{"saved":false},"devices.porch-light.password":{"saved":true}}));
    let saved = std::fs::read_to_string(dir.path().join("integrations/shelly.toml")).expect("saved file");
    assert!(!saved.contains("e2e-shelly-secret"));
    let vault = daemon.vault_store().expect("vault");
    let porch = PrincipalId::new("/adapters/shelly-porch-light").unwrap();
    assert_eq!(vault.list_metadata(Some(&porch)).expect("list").len(), 1);

    // Each device is listed under the integration's id with the name it was added with.
    let mut listed: Vec<(String, String)> = api
        .devices()
        .await
        .into_iter()
        .filter(|device| device["path"].as_str().is_some_and(|p| p.starts_with("/shelly/")))
        .map(|device| {
            (
                device["name"].as_str().unwrap_or_default().to_string(),
                device["integration"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        vec![
            ("Kitchen".to_string(), "shelly".to_string()),
            // Listed by the name it was given, as typed.
            ("Porch light".to_string(), "shelly".to_string()),
        ]
    );

    let (status, removed) = api.call(reqwest::Method::DELETE, "/v1/integrations/shelly", None).await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert!(api.status_of("shelly").await.is_none());
    let left: Vec<Value> = api
        .devices()
        .await
        .into_iter()
        .filter(|device| device["integration"].as_str().is_some_and(|i| i.starts_with("shelly")))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    assert!(daemon.bus().paths().match_glob(&wrath_core::PathGlob::new("/shelly/**").unwrap()).is_empty());
    assert!(vault.list_metadata(Some(&porch)).expect("list").is_empty());
    daemon.shutdown().await.expect("clean shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unifi_add_pins_before_credentials_and_refuses_a_replacement_certificate() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let console = || {
        let pair = rcgen::generate_simple_self_signed(vec!["unifi.local".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(pair.key_pair.serialize_der());
        let tls = rustls::ServerConfig::builder().with_no_client_auth()
            .with_single_cert(vec![pair.cert.der().clone()], key.into()).unwrap();
        (tokio_rustls::TlsAcceptor::from(Arc::new(tls)), pair.cert.pem())
    };
    let (tls, pem) = console();
    let sites = ("/proxy/network/integration/v1/sites?offset=0&limit=200", r#"{"count":1,"offset":0,"limit":200,"totalCount":1,"data":[{"id":"00000000-0000-0000-0000-000000000001","internalReference":"default","name":"Site"}]}"#);
    let clients = ("/proxy/network/integration/v1/sites/00000000-0000-0000-0000-000000000001/clients?offset=0&limit=200", r#"{"count":0,"offset":0,"limit":200,"totalCount":0,"data":[]}"#);
    let respond = async |(route, body): (&str, &str)| {
        let mut socket = BufReader::new(tls.accept(listener.accept().await.unwrap().0).await.unwrap());
        let mut headers = String::new();
        while socket.read_line(&mut headers).await.unwrap() > 0 && !headers.ends_with("\r\n\r\n") {}
        if route.is_empty() {
            assert!(headers.is_empty(), "no request during certificate learning");
            return;
        }
        assert!(headers.starts_with(&format!("GET {route} ")));
        assert!(headers.to_lowercase().contains("x-api-key: fixture-key\r\n"));
        let status = if body.is_empty() { "401 Unauthorized" } else { "200 OK" };
        socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
    };
    let serve = async {
        for request in [("", ""), sites, clients, ("/proxy/protect/integration/v1/cameras", "")] {
            respond(request).await;
        }
    };
    let dir = tempfile::tempdir().unwrap();
    let daemon = DaemonRuntime::start(load(dir.path())).await.unwrap();
    let api = Api::new(&daemon, ROOT_TOKEN);
    let path = "/v1/integrations/unifi";
    let add = || api.post(path, json!({"values":{"host":"127.0.0.1","port":port,"api_key":"fixture-key"}}));
    let refused = async { drop(listener.accept().await.unwrap()) };
    let ((status, problem), ()) = tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(add(), refused) }).await.unwrap();
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert!(problem["error"]["message"].as_str().unwrap().contains("certificate"));
    let owner = PrincipalId::new("/adapters/unifi").unwrap();
    assert!(daemon.vault_store().unwrap().list_metadata(Some(&owner)).unwrap().is_empty());
    assert!(!dir.path().join("integrations/unifi.toml").exists());
    let ((status, added), ()) = tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(add(), serve) }).await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{added}");
    assert_eq!(api.status_of("unifi").await.unwrap()["state"], "running");
    let saved = || std::fs::read_to_string(dir.path().join("integrations/unifi.toml")).unwrap();
    let original = saved();
    assert!(original.contains("BEGIN CERTIFICATE") && !original.contains("fixture-key"));
    let edit = |enabled| api.call(reqwest::Method::PATCH, path, Some(json!({"enabled":enabled})));
    assert_eq!(edit(false).await.0, StatusCode::OK);
    let replaced = async || {
        assert!(console().0.accept(listener.accept().await.unwrap().0).await.is_err());
    };
    let ((_, changed), ()) = tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(edit(true), replaced()) }).await.unwrap();
    assert!(changed["integration"]["message"].as_str().unwrap().contains("certificate may have changed"), "{changed}");
    assert_eq!(saved(), original);
    daemon.shutdown().await.unwrap();

    // A configured person mounts immediately, before the first TLS handshake.
    use wrath_adapter_unifi::{UnifiAdapter, UnifiAdapterConfig, UnifiAuthKind, UnifiCredential};
    for (replacement, reason) in [(true, "certificate was rejected"), (false, "refused the credential")] {
        let mut config = UnifiAdapterConfig::new().with_console("127.0.0.1", port)
            .with_pinned_ca_pem(pem.as_bytes()).with_protect(false)
            .with_tracked_client("aa:bb:cc:dd:ee:ff", "ada");
        config.integration_api = true;
        let key = UnifiCredential::from_token("secret://unifi/api-key", UnifiAuthKind::ApiKey, "fixture-key");
        let adapter = UnifiAdapter::build(config, key).unwrap();
        let harness = wrath_adapter_sdk::TestHarness::new();
        let reject = async {
            if replacement {
                replaced().await;
            } else {
                respond(sites).await;
                respond((clients.0, "")).await;
            }
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(harness.mount_app(adapter.app()), reject)
        }).await.unwrap();
        let error = result.expect_err("startup must reject the primary failure");
        assert!(error.to_string().contains(reason), "{error}");
        harness.shutdown();
    }
}

/// Stands in for one connection to each printer: answers with a fixed certificate fingerprint
/// for the addresses it knows and fails for the rest, counting what it was asked.
struct FixedCertificates {
    asked: AtomicUsize,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

const PRINTER_PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[async_trait]
impl wrath_daemon::cert_pin::CertificateLearner for FixedCertificates {
    async fn learn(&self, host: &str, port: u16, allowed_cidrs: &[String]) -> Result<String, String> {
        assert_eq!(port, wrath_adapter_bambu::DEFAULT_MQTT_TLS_PORT);
        self.asked.fetch_add(1, Ordering::Relaxed);
        assert_eq!(allowed_cidrs, [format!("{host}/32")], "learning stays on the printer's address");
        self.entered.notify_one();
        tokio::time::timeout(Duration::from_secs(10), self.release.notified()).await.unwrap();
        if host == "127.0.0.9" {
            Ok(PRINTER_PIN.to_string())
        } else {
            Err("connection refused".to_string())
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_printer_added_from_the_app_is_pinned_to_the_certificate_it_shows_first() {
    let dir = tempfile::tempdir().unwrap();
    let learner = Arc::new(FixedCertificates { asked: 0.into(), entered: Default::default(), release: Default::default() });
    let daemon = DaemonRuntime::start_with_options(
        load(dir.path()),
        DaemonOptions {
            certificate_learner: Some(Arc::clone(&learner) as Arc<dyn wrath_daemon::cert_pin::CertificateLearner>),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("hub starts");
    let api = Api::new(&daemon, ROOT_TOKEN);

    // The form says what happens to the certificate.
    let (_, catalog) = api.get("/v1/integrations/catalog").await;
    let help = catalog_entry(&catalog, "bambu")["fields"][0]["help"].as_str().unwrap_or_default().to_string();
    assert!(help.contains("saves the certificate"), "{help}");

    // A printer the hub cannot reach is not added, and nothing is saved.
    let adding = api.post(
        "/v1/integrations/bambu",
        json!({"values":{"devices":[{"name":"P1","host":"127.0.0.8","serial":"01S00A000000002","access_code":"e2ebambu"}]}}),
    );
    let reads = async {
        learner.entered.notified().await;
        let (_, catalog) = api.get("/v1/integrations/catalog").await;
        assert_eq!(catalog_entry(&catalog, "bambu")["state"], "not_added");
        assert_eq!(api.get("/v1/integrations/bambu/settings").await.0, StatusCode::NOT_FOUND);
        assert_eq!(api.get("/v1/integrations/found").await.0, StatusCode::OK);
        learner.release.notify_one();
    };
    let ((status, refused), ()) = tokio::join!(adding, async {
        tokio::time::timeout(Duration::from_secs(3), reads).await.expect("reads must not wait for the printer");
    });
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["error"]["code"], "device_unreachable");
    assert!(refused["error"]["message"].as_str().unwrap_or_default().starts_with("The hub could not reach the printer at 127.0.0.8"));
    assert!(!dir.path().join("integrations/bambu.toml").exists());

    // A printer it reaches is saved with the certificate it showed, never with checks skipped.
    let adding = api
        .post(
            "/v1/integrations/bambu",
            json!({"values":{"devices":[{"name":"X1","host":"127.0.0.9","serial":"01S00A000000001","access_code":"e2ebambu"}]}}),
        );
    let install = async {
        learner.entered.notified().await;
        let plugin = dir.path().join("plugins/bambu");
        let source = FsPath::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/wiz");
        std::fs::create_dir_all(&plugin).unwrap();
        let manifest = std::fs::read_to_string(source.join("plugin.toml")).unwrap().replace("\"wiz\"", "\"bambu\"");
        std::fs::write(plugin.join("plugin.toml"), manifest).unwrap();
        std::fs::copy(source.join("codec.js"), plugin.join("codec.js")).unwrap();
        let (_, catalog) = api.get("/v1/integrations/catalog").await;
        assert_ne!(catalog_entry(&catalog, "bambu")["name"], "WiZ");
        assert_eq!(api.get("/v1/integrations/bambu/settings").await.0, StatusCode::NOT_FOUND);
        learner.release.notify_one();
    };
    let ((status, added), ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(adding, install)
    }).await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let saved = std::fs::read_to_string(dir.path().join("integrations/bambu.toml")).expect("saved file");
    assert!(saved.contains(&format!("pinned_cert_sha256 = \"{PRINTER_PIN}\"")), "{saved}");
    assert!(!saved.contains("tls_insecure"), "{saved}");
    assert!(!saved.contains("e2ebambu"), "the access code stays in the vault");

    // Changing the same printer keeps its pin without connecting again.
    let asked_before = learner.asked.load(Ordering::Relaxed);
    let (status, changed) = api
        .call(reqwest::Method::PATCH, "/v1/integrations/bambu", Some(json!({"enabled": false})))
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(learner.asked.load(Ordering::Relaxed), asked_before);
    let saved = std::fs::read_to_string(dir.path().join("integrations/bambu.toml")).expect("saved file");
    assert!(saved.contains(PRINTER_PIN), "{saved}");

    // A failed change must neither move nor overwrite the existing credential.
    let vault = daemon.vault_store().unwrap().clone();
    let owner = PrincipalId::new("/adapters/bambu-x1").unwrap();
    let check = || {
        let code = vault.get(&owner, "bambu-x1-access_code").unwrap().unwrap();
        assert!(code.metadata.allows_host("127.0.0.9"));
        assert_eq!(code.value.as_bytes(), b"e2ebambu");
    };
    let patch = |replace: bool| {
        let mut printer = json!({"id":"x1","name":"X1","host":"127.0.0.8","serial":"01S00A000000001"});
        if replace { printer["access_code"] = json!("newcode1"); }
        api.call(reqwest::Method::PATCH, "/v1/integrations/bambu", Some(json!({"values":{"devices":[printer]}})))
    };
    for replace in [false, true] {
        let read = async {
            learner.entered.notified().await;
            let (_, settings) = api.get("/v1/integrations/bambu/settings").await;
            assert_eq!(settings["values"]["devices"][0]["host"], "127.0.0.9");
            assert_eq!(settings["secrets"]["devices.x1.access_code"]["saved"], true);
            check();
            learner.release.notify_one();
        };
        let ((_, error), ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(patch(replace), read)
        }).await.unwrap();
        assert_eq!(error["error"]["code"], "device_unreachable");
        check();
    }
    let ((status, _), ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(patch(true), async {
            learner.entered.notified().await;
            daemon.shutdown().await.expect("clean shutdown");
        })
    }).await.expect("shutdown cancels TLS");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    check();
    assert_eq!(std::fs::read_to_string(dir.path().join("integrations/bambu.toml")).unwrap(), saved);
}

#[tokio::test]
async fn shutdown_joins_pending_bridge_pairing_and_open_stream() {
    struct PendingBridge(watch::Sender<()>, tokio::sync::Notify);

    #[async_trait]
    impl HuePairer for PendingBridge {
        async fn pair(
            &self,
            _: wrath_adapter_hue::HuePairingConfig,
            _: watch::Receiver<bool>,
        ) -> Result<HueCredentials, String> {
            let _active = self.0.subscribe();
            self.1.notify_one();
            std::future::pending().await
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let bridge = Arc::new(PendingBridge(watch::channel(()).0, Default::default()));
    let daemon = DaemonRuntime::start_with_options(
        load(dir.path()),
        DaemonOptions { hue_pairer: Some(bridge.clone()), ..Default::default() },
    ).await.unwrap();
    let api = Api::new(&daemon, ROOT_TOKEN);
    let (_, session) = api.post("/v1/integrations/hue/pairing", json!({"values":{"host":"127.0.0.1"}})).await;
    let id = session["pairing_id"].as_str().unwrap();
    let (status, _) = api.post(&format!("/v1/integrations/pairing/{id}"), json!({"values":{}})).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    tokio::time::timeout(Duration::from_secs(3), bridge.1.notified()).await.unwrap();
    let writer = Arc::downgrade(daemon.error_log_store());
    let mut stream = api.client.get(format!("{}/v1/events?include_retained=false&path_glob=/fixture/**", api.base))
        .bearer_auth(ROOT_TOKEN).timeout(Duration::from_secs(8)).send().await.unwrap();
    assert_eq!(stream.status(), StatusCode::OK);
    assert!(stream.chunk().await.unwrap().is_some());
    tokio::time::timeout(Duration::from_secs(5), daemon.shutdown()).await.unwrap().unwrap();
    assert!(writer.upgrade().is_none(), "HTTP retained the error writer");
    assert!(stream.chunk().await.unwrap().is_none());
    assert_eq!(bridge.0.receiver_count(), 0);
    assert!(!dir.path().join("integrations/hue.toml").exists());
}

#[tokio::test]
async fn what_was_found_is_still_listed_after_a_restart_with_its_age() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = start_minimal(dir.path()).await;
    let api = Api::new(&daemon, ROOT_TOKEN);
    let seen = chrono::DateTime::<Utc>::from_timestamp(4_102_444_800, 0).unwrap();
    let earlier = seen - chrono::Duration::seconds(10);
    let ssdp = |id: &str, address, time| DiscoveryFoundPayload {
        transport: DiscoveryTransport::Ssdp,
        service_type: "upnp:rootdevice".into(),
        instance_name: format!("uuid:{id}::upnp:rootdevice"),
        port: None,
        ..hue_advert(id, "Philips Hue Bridge (SSDP)", address, time, 3600)
    };
    announce(
        &daemon,
        &[
            hue_advert("fp-hall", "Hall Bridge", "192.168.1.30", earlier, 3600),
            ssdp("ssdp-hall", "192.168.1.30", seen),
            ssdp("ssdp-hall", "192.168.1.30", seen),
            ssdp("ssdp-loft", "192.168.1.32", earlier),
            hue_advert("fp-loft", "Loft Bridge", "192.168.1.32", seen, 31),
            hue_advert("fp-short", "Short Bridge", "192.168.1.31", seen, 31),
        ],
    );
    let before = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let listed = api.found().await;
            if listed.len() == 3 {
                break listed;
            }
        }
    }).await.expect("all three bridges should be listed");
    assert!(before.iter().any(|item| item["name"] == "Loft Bridge"));
    let hall = |list: &[Value]| list.iter().find(|item| item["name"] == "Hall Bridge").cloned();
    let before = hall(&before).expect("the bridge is listed");
    assert_eq!(before["last_seen_ms"], seen.timestamp_millis());
    daemon.shutdown().await.expect("clean shutdown");

    // Age the short-lived announcements while the hub is down. Loft still has SSDP.
    let path = dir.path().join(wrath_daemon::admin::FOUND_FILE);
    let mut saved: Vec<DiscoveryFoundPayload> = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for fingerprint in ["fp-short", "fp-loft"] {
        let short = saved.iter_mut().find(|p| p.fingerprint == fingerprint).unwrap();
        short.expires_at = chrono::DateTime::<Utc>::UNIX_EPOCH;
    }
    std::fs::write(path, serde_json::to_vec(&saved).unwrap()).unwrap();
    let daemon = start_minimal(dir.path()).await;
    let api = Api::new(&daemon, ROOT_TOKEN);
    let after = api.found().await;
    assert_eq!(hall(&after), Some(before), "listed after the restart: {after:?}");
    assert_eq!(after.len(), 2);
    let loft = after.iter().find(|item| item["address"] == "192.168.1.32").unwrap();
    assert_eq!(loft["name"], wrath_daemon::integrations::display_name("hue"));
    assert!(after.iter().all(|item| item["name"] != "Short Bridge"), "{after:?}");
    daemon.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn removing_an_integration_forgets_the_names_and_rooms_given_to_its_devices() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = start_minimal(dir.path()).await;
    let api = Api::new(&daemon, ROOT_TOKEN);
    let add = |name: &'static str| {
        let api = &api;
        async move {
            let (status, body) = api
                .call(
                    reqwest::Method::POST,
                    "/v1/integrations/shelly",
                    Some(json!({"values": {"devices": [{"name": name, "host": "127.0.0.1", "family": "switch"}]}})),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }
    };
    add("Kitchen plug").await;
    let device = api.one_shelly().await;
    let id = device["id"].as_str().expect("id").to_owned();

    let (status, room) = api.call(reqwest::Method::POST, "/v1/rooms", Some(json!({"name": "Office"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{room}");
    let room_id = room["id"].as_str().or_else(|| room["room"]["id"].as_str()).expect("room id").to_owned();
    let (status, body) = api
        .call(reqwest::Method::PUT, &format!("/v1/devices/{id}/room"), Some(json!({"room": room_id})))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api
        .call(reqwest::Method::PATCH, &format!("/v1/devices/{id}"), Some(json!({"name": "Desk lamp"})))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(api.one_shelly().await["name"], "Desk lamp");

    let (status, body) = api.call(reqwest::Method::DELETE, "/v1/integrations/shelly", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The same device typed in again: it is called what was just typed.
    add("Kitchen plug").await;
    let again = api.one_shelly().await;
    assert_eq!(again["name"], "Kitchen plug", "the old name came back: {again}");
    assert!(again["room"].is_null(), "the old room came back: {again}");

    let rooms = std::fs::read_to_string(dir.path().join("config/rooms.toml")).unwrap_or_default();
    assert!(!rooms.contains("Desk lamp"), "{rooms}");
    daemon.shutdown().await.expect("clean shutdown");
}

/// A Hisense TV is paired after it is added, and what it issued then is the hub's to keep:
/// renaming the TV or changing its address must not take it out of the vault. It leaves with
/// the TV.
#[tokio::test]
async fn a_tv_pairing_stays_in_the_vault_through_changes_to_its_settings_and_leaves_with_the_tv() {
    use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue};

    let dir = tempfile::tempdir().unwrap();
    let daemon = DaemonRuntime::start(load(dir.path())).await.expect("hub starts");
    let api = Api::new(&daemon, ROOT_TOKEN);
    let tv = |name: &str, host: &str| json!({"values":{"devices":[{"id":"den","name":name,"host":host,"brand":"vidaa"}]}});

    // Nothing answers on loopback: the TV is added, and never paired by the hub itself.
    let (status, added) = api
        .post("/v1/integrations/tv", json!({"values":{"devices":[{"name":"Den","host":"127.0.0.1","brand":"vidaa"}]}}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let file = dir.path().join("integrations/tv.toml");
    let handle_in = |text: &str| {
        text.lines()
            .find_map(|line| line.trim().strip_prefix("secret_handle = \"secret://"))
            .map(|rest| rest.trim_end_matches('"').to_string())
            .unwrap_or_else(|| panic!("no place for the pairing in:\n{text}"))
    };
    let name = handle_in(&std::fs::read_to_string(&file).expect("saved file"));

    // What the TV issues when its code is answered, written where the TV's settings point.
    let vault = daemon.vault_store().expect("vault");
    let owner = PrincipalId::new("/adapters/tv").unwrap();
    vault
        .put(SecretEntry::new(
            owner.clone(),
            &name,
            vec!["127.0.0.1".to_string()],
            SecretKind::RadioKey { protocol: "vidaa-mqtt".to_string() },
            SecretValue::from_utf8("e2e-issued-pairing"),
            None,
        ))
        .expect("pairing kept");
    let pairing = || vault.get(&owner, &name).expect("vault reads");

    // The settings do not list it: it is nothing a person typed, and nothing they can clear.
    let (_, settings) = api.get("/v1/integrations/tv/settings").await;
    assert_eq!(settings["values"]["devices"][0]["id"], "den", "{settings}");
    assert!(
        settings["secrets"].as_object().unwrap().keys().all(|key| !key.ends_with(".pairing")),
        "{settings}"
    );

    for (what, name_now, host) in [
        ("saving the settings unchanged", "Den", "127.0.0.1"),
        ("a rename", "Family Room", "127.0.0.1"),
        ("a new address", "Family Room", "127.0.0.2"),
    ] {
        let (status, changed) = api.call(reqwest::Method::PATCH, "/v1/integrations/tv", Some(tv(name_now, host))).await;
        assert_eq!(status, StatusCode::OK, "{what}: {changed}");
        let kept = pairing().unwrap_or_else(|| panic!("{what} took the pairing out of the vault"));
        assert_eq!(kept.value.as_str().unwrap(), "e2e-issued-pairing", "{what}");
        // The TV still looks for it in the same place, and may use it at its address.
        assert_eq!(handle_in(&std::fs::read_to_string(&file).expect("saved file")), name, "{what}");
        assert!(kept.metadata.allows_host(host), "{what}: the pairing cannot be used at {host}");
    }

    let (status, removed) = api.call(reqwest::Method::DELETE, "/v1/integrations/tv", None).await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert!(pairing().is_none(), "the pairing outlived the TV");
    daemon.shutdown().await.expect("clean shutdown");
}