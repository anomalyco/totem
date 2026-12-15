//! End-to-end tests for the `wrathd` daemon.
//!
//! Sixteen scenarios are exercised against the real runtime, SQLite state store,
//! Vault, Recorder, Clock, Sun, Flow engine, HTTP API, Home Assistant bridge,
//! guided setup flows and encrypted backup:
//!
//! 1. `${ENV_VAR}` expansion and refusal of literal secrets in `wrath.toml`.
//! 2. Boot with several Adapters, a Sun-driven Flow and Recorder persistence.
//! 3. Restart over the same `state.db`, keeping Thing identity, Grants, Flows
//!    and household principals (with their bearer tokens) usable.
//! 4. Encrypted backup/restore round trip covering every bundled artefact.
//! 5. Multi-user household authorisation: Guest denied Critical, allowed
//!    Standard; Admin allowed Critical; revocation invalidates the token.
//! 6. Read-only Home Assistant mirroring: inbound `state_changed` becomes a
//!    Wrath Fact while outbound writes are rejected before reaching HA.
//! 7. Guided setup from discovered candidates: Hue link-button pairing and the
//!    HA side-by-side mirror flow seal credentials into the Vault; setup step
//!    Events never reach the Recorder or the raw database file.
//! 8. Boot with every local Adapter enabled and dynamic adapter lifecycle
//!    (start/stop) through the supervisor.
//! 9. Notify Vault secret resolution: a local webhook channel's HMAC key is read
//!    from the Vault, and startup fails closed when the handle is missing.
//! 10. Boot with the newer built-in Adapter sections (`diagnostics`, `helpers`,
//!     `config`, `backup`) enabled together, then a second boot over the same
//!     data directory.
//! 11. `side_by_side_readonly` accepts the passive `diagnostics` and `calendar`
//!     sections and boots with them.
//! 12. `side_by_side_readonly` refuses every write-capable newer section
//!     (`config`, `backup`, `helpers`, `shelly`, `media`, `camera`, `voice`,
//!     `zigbee`, `sonos`, `tplink`, `wled`, `lifx`),
//!     each document otherwise valid under the `standard` profile.
//! 13. Configuration hygiene for the newer secret fields: a literal
//!     `backup.passphrase` or `camera.cameras[].password` is rejected before
//!     deserialization, and every newer `secret_handle` must be a `secret://`
//!     Vault reference.
//! 14. `side_by_side_readonly` refuses a dynamically started Adapter that accepts
//!     no Schema at all yet declares a `BusAction::Request` grant, while the
//!     identical Adapter starts under the `standard` profile.
//! 15. A real `backup.create.request@1` Request over the bus archives the daemon
//!     bundle: the correlated Response reports `ok`, the archive lands inside
//!     `backup.archive_dir`, and the included-entry list carries `state.db` and
//!     `vault.bin`.
//! 16. `[backup]` fails closed on a layout it can never archive: the document is
//!     refused when `[vault]` is disabled or `vault.path` is not
//!     `<data_dir>/vault.bin`, and accepted when it is.
//!
//! All fixtures use RFC 5737 / loopback / RFC 1918 example addresses only, and
//! every temporary directory is removed by an RAII guard.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_backup::{backup_create_request_name, BACKUP_THING_PATH};
use wrath_adapter_discovery::{CatalogMatch, DiscoveryFoundPayload, DiscoveryTransport};
use wrath_adapter_flow::{EmitAction, FlowSpec, TransformSpec, TriggerRoute};
use wrath_adapter_ha_bridge::mock::MockHaServer;
use wrath_adapter_ha_bridge::{BridgeStatus, HaStateObject};
use wrath_adapter_homekit::{FilePairingStore, PairingStore};
use wrath_adapter_recorder::RecorderQueryRequest;
use wrath_adapter_setup::{
    instance_secret_name, schema_flow_list, schema_flow_start, schema_flow_step, vault_handle,
    HA_BRIDGE_ADAPTER_ID, HA_SECRET_PREFIX, HA_TOKEN_SECRET_NAME, HUE_ADAPTER_ID,
    HUE_APPLICATION_KEY_SECRET_NAME, HUE_CLIENT_KEY_SECRET_NAME, HUE_SECRET_PREFIX,
};
use wrath_adapter_state::{PersistedThingMount, PrincipalRole, StateStorage, StateStore};
use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, CoreError, DeliveryClass,
    EgressRule, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path,
    PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, SafetyClass, SandboxCapability,
    Schema, SchemaName, SchemaPattern, SubscriberClass, Subscription, ThingId,
};
use wrath_daemon::backup::{
    create_encrypted_backup, restore_encrypted_backup, BackupCreateRequest, BackupKdfParams,
    BackupRestoreTargets, BACKUP_ARCHIVE_VERSION,
};
use wrath_daemon::config::{ConfigError, DaemonConfig, SafetyProfile};
use wrath_daemon::integrations::IntegrationState;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

/// Root bearer credential used by every fixture configuration.
const ROOT_TOKEN: &str = "wrath_e2e_root_token_0123456789abcdef";
/// Vault master passphrase used by every fixture configuration.
const VAULT_PASSPHRASE: &str = "wrath-e2e-vault-passphrase";
/// Backup archive passphrase (must be at least `MIN_BACKUP_PASSPHRASE_LEN`).
const BACKUP_PASSPHRASE: &[u8] = b"wrath-e2e-backup-passphrase";
/// Opaque backup key id accepted by the `[backup]` Adapter fixtures. A key id is a
/// public identifier (`[a-z0-9_-]{1,64}`), never passphrase material.
const BACKUP_KEY_ID: &str = "e2e-backup-key";
/// Valid HAP setup code used by the HomeKit pairing store fixture.
const SETUP_CODE: &str = "123-45-678";
/// 32-byte Insteon modem key sealed in the Vault fixture.
const RADIO_KEY: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];
/// Fabricated Hue application key returned by the loopback mock bridge.
const HUE_APPLICATION_KEY: &str = "e2e-sealed-hue-app-key-999";
/// Fabricated Hue entertainment `clientkey` returned by the mock bridge.
const HUE_CLIENT_KEY: &str = "AABBCCDDEEFF00112233445566778899";
/// Fabricated Home Assistant long-lived token sealed by the mirror flow.
const HA_E2E_TOKEN: &str = "e2e-super-secret-ha-token-xyz";
/// Discovery fingerprint of the fixture Hue bridge candidate.
const HUE_CANDIDATE_FINGERPRINT: &str = "fp-e2e-hue-bridge";
/// Discovery fingerprint of the fixture Home Assistant candidate.
const HA_CANDIDATE_FINGERPRINT: &str = "fp-e2e-home-assistant";

// ---------------------------------------------------------------------------
// Fixtures and helpers
// ---------------------------------------------------------------------------

/// Temporary directory removed on drop, even when an assertion panics.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("wrath-e2e-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self { path }
    }

    fn path(&self) -> &FsPath {
        &self.path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn path(raw: &str) -> Path {
    Path::new(raw).expect("valid static test Path")
}

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("valid static test Schema")
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).expect("valid static test principal")
}

fn glob(raw: &str) -> PathGlob {
    PathGlob::new(raw).expect("valid static test glob")
}

/// Environment lookup backing every fixture document.
fn fixture_env(name: &str) -> Option<String> {
    match name {
        "WRATH_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "WRATH_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        "WRATH_HA_TOKEN" => Some("fixture-ha-token".to_string()),
        "WRATH_HUE_APP_KEY" => Some("fixture-hue-application-key".to_string()),
        "WRATH_MQTT_USERNAME" => Some("wrath".to_string()),
        "WRATH_MQTT_PASSWORD" => Some("fixture-mqtt-password".to_string()),
        "WRATH_HOMEKIT_SETUP_CODE" => Some(SETUP_CODE.to_string()),
        "WRATH_FEDERATION_TOKEN" => Some("fixture-federation-token".to_string()),
        // Archive passphrase for the `[backup]` Adapter section. It must expand
        // to at least `MIN_BACKUP_PASSPHRASE_LEN` (12) characters.
        "WRATH_BACKUP_PASSPHRASE" => {
            Some(String::from_utf8(BACKUP_PASSPHRASE.to_vec()).expect("ASCII fixture passphrase"))
        }
        // ONVIF credential for a `[camera]` device.
        "WRATH_CAMERA_PASSWORD" => Some("wrath-e2e-camera-password".to_string()),
        _ => None,
    }
}

fn load_config(dir: &FsPath) -> DaemonConfig {
    DaemonConfig::from_toml_str_with_env(&config_toml(dir), fixture_env)
        .expect("fixture configuration must parse and validate")
}

/// Fixture configuration: every built-in Adapter that does not need outbound
/// network access is enabled. The HTTP API binds an ephemeral loopback port.
fn config_toml(dir: &FsPath) -> String {
    let dir = dir.display();
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[recorder]
enabled = true
db_path = "{dir}/recorder.db"
max_age_days = 7
max_events = 10000
purge_interval_secs = 60

[clock]
enabled = true

[[clock.schedules]]
name = "e2e"
interval_ms = 3600000
emit_on_start = false

[sun]
enabled = true
latitude = 51.4779
longitude = -0.0015
clock_glob = "/adapters/clock/**"
emit_on_start = false

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []
"#
    )
}

/// Registers a schema directly on the bus, bypassing Adapter grants (the test
/// acts as the operator bootstrapping fixture Schemas).
fn register_schema(bus: &EventBus, name: &SchemaName, safety: SafetyClass) {
    bus.schemas()
        .register(Schema::new(name.clone(), json!({ "type": "object" })).with_safety(safety))
        .expect("fixture Schema registration");
}

/// Grants `who` every bus action over every Path and Schema.
fn grant_everything(bus: &EventBus, who: &PrincipalId) {
    bus.grants().register_principal(
        who.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    for action in [BusAction::Emit, BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                who.clone(),
                action,
                GrantTarget::PathGlob(glob("/**")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("fixture Grant");
    }
}

fn observer(bus: &Arc<EventBus>, who: &PrincipalId, name: &SchemaName) -> Subscription {
    observer_on(bus, who, "/**", name)
}

/// Observes one Schema under a specific Path glob, live only.
///
/// Retained replay is disabled so a test that subscribes *after* a prefix is
/// already populated (for example a mirrored Home Assistant Thing) observes
/// exactly the next live Event, not the retained last value.
fn observer_on(
    bus: &Arc<EventBus>,
    who: &PrincipalId,
    target_glob: &str,
    name: &SchemaName,
) -> Subscription {
    grant_everything(bus, who);
    bus.subscribe(Route::observer(
        who.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(glob(target_glob)),
            SchemaPattern::Exact(name.clone()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 64 },
    ))
}

async fn recv_event(sub: &Subscription, wait: Duration) -> Option<Event> {
    match tokio::time::timeout(wait, sub.recv()).await {
        Ok(Some(delivery)) => Some(delivery.event),
        _ => None,
    }
}

/// Passive root observer over every Path and Schema, used to prove that even root
/// cannot passively receive the ephemeral `setup.flow.step@1` (S1-01).
fn root_any_observer(bus: &Arc<EventBus>) -> Subscription {
    bus.subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(glob("/**")), SchemaPattern::Any)
            .with_retained(false),
        DeliveryClass::Latest { capacity: 256 },
    ))
}

fn http_url(addr: SocketAddr, suffix: &str) -> String {
    format!("http://{addr}{suffix}")
}

async fn wait_for_health(client: &reqwest::Client, addr: SocketAddr) -> Value {
    for _ in 0..120 {
        if let Ok(response) = client.get(http_url(addr, "/v1/health")).send().await {
            if response.status().is_success() {
                return response.json().await.expect("health JSON body");
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("daemon HTTP API did not become healthy at {addr}");
}

async fn wait_for_recorded_schema(daemon: &RunningDaemon, name: &SchemaName) -> Vec<Event> {
    let handle = daemon
        .recorder_handle()
        .expect("Recorder is enabled in the fixture configuration");
    for _ in 0..120 {
        let request = RecorderQueryRequest {
            schema: Some(name.clone()),
            ..RecorderQueryRequest::default()
        };
        let response = handle
            .recorder()
            .store()
            .query(&request)
            .expect("Recorder query");
        if !response.events.is_empty() {
            return response.events;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Recorder never persisted an Event for {name}");
}

/// Soil-to-sunrise Flow: a Sun position Event becomes a lamp Fact Event.
fn sun_flow(lamp_schema: &SchemaName) -> FlowSpec {
    FlowSpec {
        id: "sunrise-lamp".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(glob("/astronomy/**")),
            SchemaPattern::Exact(schema("sun@1")),
        )),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: path("/rooms/office/lamp"),
            schema: lamp_schema.clone(),
            payload_override: Some(json!({ "on": true, "source": "sun" })),
            idempotency_key_template: None,
        }],
    }
}

/// Clock-to-lamp Flow used by the restart scenario.
fn restart_flow(lamp_schema: &SchemaName) -> FlowSpec {
    FlowSpec {
        id: "restart-lamp".to_string(),
        name: None,
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(path("/adapters/clock/e2e")),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
        conditions: Vec::new(),
        condition_mode: Default::default(),
        emit_actions: vec![EmitAction::EmitFact {
            target_path: path("/rooms/office/lamp"),
            schema: lamp_schema.clone(),
            payload_override: Some(json!({ "on": true, "source": "clock" })),
            idempotency_key_template: None,
        }],
    }
}

/// Sends a `POST /v1/requests` and classifies the outcome as `response`,
/// `rejection` or an HTTP status marker.
async fn request_outcome(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    target_path: &str,
    target_schema: &str,
) -> (u16, String, Option<String>) {
    let response = client
        .post(http_url(addr, "/v1/requests"))
        .bearer_auth(token)
        .json(&json!({
            "path": target_path,
            "schema": target_schema,
            "payload": { "action": "on" },
            "deadline_ms": 2_000,
        }))
        .send()
        .await
        .expect("POST /v1/requests");
    let status = response.status().as_u16();
    if status != 200 {
        return (status, format!("http_{status}"), None);
    }
    let body: Value = response.json().await.expect("RequestResponse JSON body");
    let kind = body
        .pointer("/outcome/kind/type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let reason = body
        .pointer("/outcome/kind/reason/code")
        .and_then(Value::as_str)
        .map(str::to_string);
    (status, kind, reason)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Configuration for Scenario 6: a side-by-side read-only Home Assistant mirror.
fn ha_bridge_read_only_config_toml(dir: &FsPath, ws_url: &str) -> String {
    let dir = dir.display();
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-ha-readonly"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"
safety_profile = "side_by_side_readonly"

[ha_bridge]
enabled = true
ws_url = "{ws_url}"
token = "${{WRATH_HA_TOKEN}}"
owned_prefix = "/ha"
read_only = true
allowed_cidrs = ["127.0.0.1/32"]
"#
    )
}

/// Configuration for Scenario 7: guided setup fed by discovery, with a Vault and
/// a Recorder. Discovery binds no LAN multicast sockets (`mdns`/`ssdp` = false),
/// so the test emits `discovery.found@1` Facts itself over loopback.
fn guided_setup_config_toml(dir: &FsPath) -> String {
    let dir = dir.display();
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-setup"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[recorder]
enabled = true
db_path = "{dir}/recorder.db"
max_age_days = 7
max_events = 10000
purge_interval_secs = 60

[discovery]
enabled = true
mdns = false
ssdp = false
max_active_candidates = 16

[setup]
enabled = true
owned_prefix = "/adapters/setup"
allowed_cidrs = ["127.0.0.1/32", "::1/128"]
max_active_flows = 8
max_discovered_candidates = 16
"#
    )
}

/// Configuration for Scenario 8: every Adapter that needs no outbound LAN
/// hardware is enabled; every hardware Adapter is present but disabled.
fn all_local_adapters_config_toml(dir: &FsPath) -> String {
    let dir = dir.display();
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-all-local"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"
safety_profile = "standard"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[recorder]
enabled = true
db_path = "{dir}/recorder.db"
max_age_days = 7
max_events = 10000
purge_interval_secs = 60

[clock]
enabled = true

[[clock.schedules]]
name = "manual"
interval_ms = 60000
emit_on_start = false

[sun]
enabled = true
latitude = 51.4779
longitude = -0.0015
clock_glob = "/adapters/clock/**"
emit_on_start = false

[flows]
enabled = true
max_concurrent_requests = 8
definitions = []

[discovery]
enabled = true
mdns = false
ssdp = false
max_active_candidates = 16

[setup]
enabled = true
owned_prefix = "/adapters/setup"
allowed_cidrs = ["127.0.0.1/32", "::1/128"]
max_active_flows = 8
max_discovered_candidates = 16

[notify]
enabled = true
owned_prefix = "/notify"
default_channel = "default"

[[notify.channels]]
name = "default"
kind = "mock"

[presence]
enabled = true
owned_prefix = "/presence"
people = ["alex"]
clock_glob = "/adapters/clock/**"

[[presence.zones]]
name = "home"
lat = 51.4779
lon = -0.0015
radius_m = 150.0

[energy]
enabled = true
owned_prefix = "/adapters/energy"
subscribe_glob = "/meters/**"
currency = "USD"
utc_offset_minutes = 0
default_import_rate = 0.15
default_export_rate = 0.05
emit_on_update = true
allow_self_declared_roles = false

[[energy.bindings]]
glob = "/meters/grid/**"
role = "grid_import"

[ha_bridge]
enabled = false
ws_url = "ws://127.0.0.1:8123/api/websocket"
token = "${{WRATH_HA_TOKEN}}"
read_only = true

[hue]
enabled = false
base_url = "https://127.0.0.1:443"
application_key = "${{WRATH_HUE_APP_KEY}}"

[lutron]
enabled = false

[insteon]
enabled = false

[homekit]
enabled = false
setup_code = "${{WRATH_HOMEKIT_SETUP_CODE}}"

[homekit_controller]
enabled = false

[mqtt]
enabled = false
host = "127.0.0.1"
username = "${{WRATH_MQTT_USERNAME}}"
password = "${{WRATH_MQTT_PASSWORD}}"

[esphome]
enabled = false

[zwave]
enabled = false

[matter]
enabled = false

[aladdin]
enabled = false
api_base_url = "https://127.0.0.1:443"
secret_handle = "secret://adapters/aladdin/cloud-token"

[federation.hub]
enabled = false

[federation.edge]
enabled = false
"#
    )
}

/// Configuration for Scenario 9: a local webhook Notify channel whose HMAC key is
/// resolved from the encrypted Vault.
fn notify_vault_config_toml(dir: &FsPath, handle: &str) -> String {
    let dir = dir.display();
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-notify"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[notify]
enabled = true
owned_prefix = "/notify"
default_channel = "hook"
allowed_cidrs = ["127.0.0.1/32"]

[[notify.channels]]
name = "hook"
kind = "webhook"
url = "http://127.0.0.1:9/wrath-hook"
secret_handle = "{handle}"
"#
    )
}

fn outcome_kind(body: &Value) -> &str {
    body.pointer("/outcome/kind/type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
}

fn outcome_payload(body: &Value) -> Value {
    body.pointer("/outcome/payload")
        .cloned()
        .unwrap_or(Value::Null)
}

/// Sends an authenticated `POST /v1/requests` and returns the whole response body.
async fn post_bus_request(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    target_path: &str,
    target_schema: &SchemaName,
    payload: Value,
    deadline_ms: u64,
) -> Value {
    let response = client
        .post(http_url(addr, "/v1/requests"))
        .bearer_auth(token)
        .json(&json!({
            "path": target_path,
            "schema": target_schema.to_string(),
            "payload": payload,
            "deadline_ms": deadline_ms,
        }))
        .send()
        .await
        .expect("POST /v1/requests");
    assert_eq!(
        response.status(),
        200,
        "request to '{target_path}' ({target_schema}) was refused"
    );
    response.json().await.expect("RequestResponse JSON body")
}

/// Sends a guided setup request to `/adapters/setup` and requires an answer.
async fn setup_request(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    schema_name: &SchemaName,
    payload: Value,
    deadline_ms: u64,
) -> Value {
    let body = post_bus_request(
        client,
        addr,
        token,
        "/adapters/setup",
        schema_name,
        payload,
        deadline_ms,
    )
    .await;
    assert_eq!(
        outcome_kind(&body),
        "response",
        "setup request {schema_name} must be answered by the setup Adapter, got: {body}"
    );
    body
}

/// Waits until two discovered setup candidates are reported by `setup.flow.list@1`.
async fn wait_for_setup_candidates(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
) -> Value {
    let mut last = Value::Null;
    for _ in 0..200 {
        let body = post_bus_request(
            client,
            addr,
            token,
            "/adapters/setup",
            &schema_flow_list(),
            json!({}),
            2_000,
        )
        .await;
        if outcome_kind(&body) == "response" {
            last = outcome_payload(&body);
            let enough = last
                .get("discovered_candidates")
                .and_then(Value::as_array)
                .is_some_and(|candidates| candidates.len() >= 2);
            if enough {
                return last;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("setup.flow.list@1 never reported both discovered candidates; last answer: {last}");
}

/// Waits (bounded) for an Adapter to finish its initial Home Assistant sync.
async fn wait_for_bridge_synced(daemon: &RunningDaemon) -> BridgeStatus {
    for _ in 0..400 {
        match daemon.ha_bridge_status() {
            Some(status @ BridgeStatus::Synced { .. }) => return status,
            Some(BridgeStatus::AuthFailed { message }) => {
                panic!("the read-only Home Assistant bridge failed authentication: {message}")
            }
            Some(BridgeStatus::Stopped) => {
                panic!("the read-only Home Assistant bridge stopped before syncing")
            }
            _ => tokio::time::sleep(Duration::from_millis(25)).await,
        }
    }
    panic!(
        "the Home Assistant bridge never reached BridgeStatus::Synced (last: {:?})",
        daemon.ha_bridge_status()
    );
}

/// Waits (bounded) until `name` is registered on the bus.
async fn wait_for_schema(bus: &Arc<EventBus>, name: &SchemaName) {
    for _ in 0..200 {
        if bus.schemas().get(name).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("Schema {name} was never registered on the bus");
}

/// Fixture `discovery.found@1` payload for a loopback Philips Hue bridge.
fn hue_discovery_payload(port: u16) -> DiscoveryFoundPayload {
    let now = Utc::now();
    DiscoveryFoundPayload {
        fingerprint: HUE_CANDIDATE_FINGERPRINT.to_string(),
        transport: DiscoveryTransport::Ssdp,
        scope: "loopback".to_string(),
        service_type: "_hue._tcp".to_string(),
        instance_name: "E2E Hue Bridge".to_string(),
        host: Some("127.0.0.1".to_string()),
        addresses: vec!["127.0.0.1".to_string()],
        port: Some(port),
        location: None,
        properties: Default::default(),
        ttl_secs: 300,
        first_seen: now,
        last_seen: now,
        expires_at: now + chrono::Duration::seconds(300),
        matched_adapters: vec![CatalogMatch {
            adapter_id: "wrath-adapter-hue".to_string(),
            rule_name: "philips-hue".to_string(),
            display_name: "Philips Hue Bridge".to_string(),
            third_party: false,
        }],
    }
}

/// Fixture `discovery.found@1` payload for a loopback Home Assistant instance.
fn home_assistant_discovery_payload(port: u16) -> DiscoveryFoundPayload {
    let now = Utc::now();
    DiscoveryFoundPayload {
        fingerprint: HA_CANDIDATE_FINGERPRINT.to_string(),
        transport: DiscoveryTransport::Mdns,
        scope: "loopback".to_string(),
        service_type: "_home-assistant._tcp".to_string(),
        instance_name: "E2E Home Assistant".to_string(),
        host: Some("127.0.0.1".to_string()),
        addresses: vec!["127.0.0.1".to_string()],
        port: Some(port),
        location: None,
        properties: Default::default(),
        ttl_secs: 300,
        first_seen: now,
        last_seen: now,
        expires_at: now + chrono::Duration::seconds(300),
        matched_adapters: vec![CatalogMatch {
            adapter_id: "wrath-adapter-ha-bridge".to_string(),
            rule_name: "home-assistant".to_string(),
            display_name: "Home Assistant".to_string(),
            third_party: false,
        }],
    }
}

/// Answer returned by the loopback Hue mock for every `POST /api` pairing poll.
async fn mock_hue_pairing() -> axum::Json<Value> {
    axum::Json(json!([{
        "success": {
            "username": HUE_APPLICATION_KEY,
            "clientkey": HUE_CLIENT_KEY,
        }
    }]))
}

/// Starts a minimal loopback Hue bridge mock and returns its address.
async fn spawn_mock_hue_bridge() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = axum::Router::new().route("/api", axum::routing::post(mock_hue_pairing));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the loopback Hue mock");
    let addr = listener.local_addr().expect("Hue mock local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

// ---------------------------------------------------------------------------
// Scenario 1: configuration parsing
// ---------------------------------------------------------------------------

#[test]
fn config_env_expansion_and_plaintext_secret_rejection() {
    let raw = config_toml(FsPath::new("/var/lib/wrath"));

    // `${WRATH_ROOT_TOKEN}` and `${WRATH_VAULT_KEY}` expand to the looked-up values.
    let config = DaemonConfig::from_toml_str_with_env(&raw, fixture_env)
        .expect("placeholders expand from the supplied environment");
    assert_eq!(config.daemon.root_token.as_deref(), Some(ROOT_TOKEN));
    assert_eq!(
        config
            .vault
            .as_ref()
            .and_then(|vault| vault.passphrase.as_deref()),
        Some(VAULT_PASSPHRASE)
    );

    // A missing variable fails closed: either during expansion or validation.
    let missing = DaemonConfig::from_toml_str_with_env(&raw, |_| None);
    let missing_rejected = match missing {
        Err(_) => true,
        Ok(config) => config.validate().is_err(),
    };
    assert!(
        missing_rejected,
        "an unset WRATH_ROOT_TOKEN must fail closed, never boot with a placeholder"
    );

    // A literal secret in wrath.toml is rejected outright.
    let literal_root = raw.replace(
        "${WRATH_ROOT_TOKEN}",
        "hardcoded_secret_value_0123456789abcdef",
    );
    let literal_root_rejected =
        match DaemonConfig::from_toml_str_with_env(&literal_root, fixture_env) {
            Err(_) => true,
            Ok(config) => config.validate().is_err(),
        };
    assert!(
        literal_root_rejected,
        "a literal daemon.root_token must never be accepted"
    );

    let literal_vault = raw.replace("${WRATH_VAULT_KEY}", "another-hardcoded-secret");
    let literal_vault_rejected =
        match DaemonConfig::from_toml_str_with_env(&literal_vault, fixture_env) {
            Err(_) => true,
            Ok(config) => config.validate().is_err(),
        };
    assert!(
        literal_vault_rejected,
        "a literal vault.passphrase must never be accepted"
    );

    // Unresolved `secret://` literals are rejected on SECRET_FIELDS (only
    // `${ENV_VAR}` placeholders are permitted so literal strings never become secrets).
    let secret_handle = DaemonConfig::from_toml_str_with_env(
        r#"
[daemon]
root_token = "secret://principals/root-token-0123456789abcdef"
"#,
        |_| None,
    );
    assert!(
        secret_handle.is_err(),
        "unresolved secret:// literals must be rejected on SECRET_FIELDS"
    );
}

// ---------------------------------------------------------------------------
// Scenario 2: multi-Adapter boot, Sun-driven Flow, Recorder persistence
// ---------------------------------------------------------------------------

#[tokio::test]
async fn daemon_boots_multiple_adapters_and_executes_flow_end_to_end() {
    let dir = TempDir::new();
    let lamp_schema = schema("lamp.power@1");
    let mut config = load_config(dir.path());
    config.flows.definitions.push(sun_flow(&lamp_schema));

    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon boots on an ephemeral loopback port");

    let client = reqwest::Client::new();
    let health = wait_for_health(&client, daemon.http_addr()).await;
    assert_eq!(health["status"], "ok");

    // The Flow target must exist before the Sun Event triggers the Flow.
    register_schema(daemon.bus(), &lamp_schema, SafetyClass::Standard);
    daemon
        .bus()
        .paths()
        .register(
            path("/rooms/office/lamp"),
            vec![lamp_schema.clone()],
            Vec::new(),
        )
        .expect("mount the Flow target Thing");

    let sun_sub = observer(daemon.bus(), &principal("/observers/sun"), &schema("sun@1"));
    let lamp_sub = observer(daemon.bus(), &principal("/observers/lamp"), &lamp_schema);

    // Deterministically drive the Clock Adapter until the Sun Adapter has
    // processed a tick and emitted its position Fact Event.
    let driver = daemon
        .clock_driver()
        .expect("Clock Adapter enabled by the fixture");
    driver.wait_ready().await.expect("Clock Adapter ready");

    let mut sun_event = None;
    for _ in 0..25 {
        driver.tick("e2e").await.expect("deterministic clock tick");
        if let Some(event) = recv_event(&sun_sub, Duration::from_millis(400)).await {
            sun_event = Some(event);
            break;
        }
    }
    let sun_event = sun_event.expect("Sun Adapter never emitted sun@1");
    assert_eq!(sun_event.schema, schema("sun@1"));

    // The Flow consumes sun@1 and emits the derived lamp Fact Event.
    let lamp_event = recv_event(&lamp_sub, Duration::from_secs(5))
        .await
        .expect("Flow never emitted the derived lamp Event");
    assert_eq!(lamp_event.schema, lamp_schema);
    assert_eq!(lamp_event.kind, EventKind::Fact);
    assert_eq!(lamp_event.path, path("/rooms/office/lamp"));
    assert_eq!(lamp_event.payload["source"], "sun");

    // The Recorder (Storage subscriber) persisted the derived Event.
    let recorded = wait_for_recorded_schema(&daemon, &lamp_schema).await;
    assert!(
        recorded.iter().any(|event| event.id == lamp_event.id),
        "Recorder history must contain the exact derived Event"
    );

    daemon.shutdown().await.expect("clean shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 3: restart over the same state.db
// ---------------------------------------------------------------------------

#[tokio::test]
async fn daemon_restart_preserves_thing_ids_grants_flows_and_principals() {
    let dir = TempDir::new();
    let lamp_path = path("/rooms/office/lamp");
    let lamp_schema = schema("lamp.power@1");
    let household = principal("/principals/household");
    let flow = restart_flow(&lamp_schema);

    // ---- First boot -------------------------------------------------------
    let daemon1 = DaemonRuntime::start(load_config(dir.path()))
        .await
        .expect("first daemon boot");
    register_schema(daemon1.bus(), &lamp_schema, SafetyClass::Standard);
    daemon1
        .bus()
        .paths()
        .register(lamp_path.clone(), vec![lamp_schema.clone()], Vec::new())
        .expect("mount /rooms/office/lamp");
    daemon1.sync_state().expect("persist the Path tree");

    let persisted = daemon1
        .state_store()
        .get_thing_by_path(&lamp_path)
        .expect("read persisted mount")
        .expect("the mount is persisted");
    let persisted_thing_id: ThingId = persisted.thing_id;

    // A Thing-pinned Grant survives path renames and is rebound on restore.
    let pinned_grant = Grant::new(
        household.clone(),
        BusAction::Request,
        GrantTarget::Thing(persisted_thing_id),
        SchemaPattern::Exact(lamp_schema.clone()),
        GrantEffect::Allow,
        PrincipalId::root(),
    );
    daemon1
        .state_store()
        .upsert_grant(&pinned_grant)
        .expect("persist the Thing-pinned Grant");

    // A path-scoped Grant must survive the restart as well.
    let path_grant = Grant::new(
        household.clone(),
        BusAction::Emit,
        GrantTarget::PathGlob(glob("/rooms/**")),
        SchemaPattern::Exact(lamp_schema.clone()),
        GrantEffect::Allow,
        PrincipalId::root(),
    );
    daemon1
        .state_store()
        .upsert_grant(&path_grant)
        .expect("persist the path-scoped Grant");
    daemon1
        .state_store()
        .upsert_flow(&flow)
        .expect("persist the Flow");

    let minted = daemon1
        .state_store()
        .mint_principal(household.clone(), PrincipalRole::Family, "Household")
        .expect("mint the Family principal");
    let household_token = minted.bearer_token.clone();

    daemon1.shutdown().await.expect("first daemon shutdown");

    // ---- Second boot (NO manual DB cleanup — real restart regression for C1!) ---
    let daemon2 = DaemonRuntime::start(load_config(dir.path()))
        .await
        .expect("second daemon boot over the same state.db");

    // Durable identity is stable and the Path is mounted on the live bus.
    let persisted_again = daemon2
        .state_store()
        .get_thing_by_path(&lamp_path)
        .expect("read restored mount")
        .expect("the mount is restored");
    assert_eq!(
        persisted_again.thing_id, persisted_thing_id,
        "the durable ThingId must be identical across restart"
    );

    let runtime_thing_id = *daemon2
        .restore_report()
        .thing_id_map
        .get(&persisted_thing_id)
        .expect("restore report maps the persisted ThingId");
    assert_eq!(
        daemon2.bus().paths().resolve(&lamp_path),
        Some(runtime_thing_id),
        "the restored Path must resolve on the live bus"
    );

    // The Thing-pinned Grant was rebound to the runtime ThingId and is active.
    let active_grants = daemon2.bus().grants().list_for_principal(&household);
    assert!(
        active_grants.iter().any(|grant| {
            grant.action == BusAction::Request
                && grant.effect == GrantEffect::Allow
                && grant.target == GrantTarget::Thing(runtime_thing_id)
                && grant.schema == SchemaPattern::Exact(lamp_schema.clone())
        }),
        "the Thing-pinned Grant must be compiled onto the live GrantTable"
    );
    assert!(
        active_grants.iter().any(|grant| {
            grant.action == BusAction::Emit
                && grant.effect == GrantEffect::Allow
                && grant.target == GrantTarget::PathGlob(glob("/rooms/**"))
                && grant.schema == SchemaPattern::Exact(lamp_schema.clone())
        }),
        "the path-scoped Grant must be compiled onto the live GrantTable"
    );

    // The Flow is reported as restored and is actively running.
    assert!(
        daemon2
            .restore_report()
            .flows
            .iter()
            .any(|restored| restored.id == flow.id),
        "restore_report().flows must contain the persisted Flow"
    );

    register_schema(daemon2.bus(), &lamp_schema, SafetyClass::Standard);
    let lamp_sub = observer(
        daemon2.bus(),
        &principal("/observers/restart"),
        &lamp_schema,
    );
    let driver = daemon2
        .clock_driver()
        .expect("Clock Adapter enabled by the fixture");
    driver.wait_ready().await.expect("Clock Adapter ready");
    driver.tick("e2e").await.expect("deterministic clock tick");
    let emitted = recv_event(&lamp_sub, Duration::from_secs(5))
        .await
        .expect("the restored Flow did not run");
    assert_eq!(emitted.schema, lamp_schema);
    assert_eq!(emitted.payload["source"], "clock");

    // The household bearer token still authenticates against the HTTP API.
    let response = reqwest::Client::new()
        .get(http_url(daemon2.http_addr(), "/v1/grants"))
        .bearer_auth(&household_token)
        .send()
        .await
        .expect("authenticated GET /v1/grants");
    assert_eq!(
        response.status(),
        200,
        "the Family bearer token must survive a restart"
    );
    let body: Value = response.json().await.expect("grants JSON body");
    assert_eq!(body["principal"], json!("/principals/household"));

    daemon2.shutdown().await.expect("second daemon shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 4: encrypted backup and restore
// ---------------------------------------------------------------------------

#[tokio::test]
async fn encrypted_backup_and_restore_roundtrip_preserves_all_state_and_keys() {
    let dir = TempDir::new();

    let config_path = dir.join("wrath.toml");
    let state_db_path = dir.join("state.db");
    let vault_path = dir.join("vault.bin");
    let pairing_path = dir.join("homekit-pairings.json");
    let extra_key_name = "signing.key";
    let extra_key_path = dir.join(extra_key_name);
    let archive_path = dir.join("backup.wrathbk");

    let config_text = config_toml(dir.path());
    std::fs::write(&config_path, &config_text).expect("write wrath.toml");

    let lamp_path = path("/rooms/office/lamp");
    let lamp_schema = schema("lamp.power@1");
    let household = principal("/principals/household");
    let flow = restart_flow(&lamp_schema);
    let radio_key_owner = principal("/adapters/insteon");
    let radio_key_name = "insteon-modem-key";
    let extra_key_bytes = b"wrath-e2e-extra-signing-key-material".to_vec();

    // Real durable state: a mounted Thing, a Thing-pinned Grant, a principal
    // and a Flow.
    let thing_id = ThingId::mint();
    {
        let store = StateStore::open(&StateStorage::SqliteFile(state_db_path.clone()))
            .expect("open fixture state.db");
        store
            .upsert_thing_mount(&PersistedThingMount {
                thing_id,
                primary_path: lamp_path.clone(),
                aliases: Vec::new(),
                schemas_emitted: vec![lamp_schema.clone()],
                schemas_accepted: Vec::new(),
                owner: Some(household.clone()),
                created_at: Utc::now(),
            })
            .expect("persist the Thing mount");
        store
            .upsert_grant(&Grant::new(
                household.clone(),
                BusAction::Request,
                GrantTarget::Thing(thing_id),
                SchemaPattern::Exact(lamp_schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .expect("persist the Thing-pinned Grant");
        store.upsert_flow(&flow).expect("persist the Flow");
        store
            .mint_principal(household.clone(), PrincipalRole::Family, "Household")
            .expect("mint the Family principal");
        store.checkpoint_wal().expect("checkpoint state.db WAL");
    }

    // Real encrypted Vault containing a persistent radio key.
    {
        let vault = VaultStore::encrypted_file(vault_path.clone(), VAULT_PASSPHRASE.as_bytes())
            .expect("create the encrypted Vault");
        vault
            .put(SecretEntry::new(
                radio_key_owner.clone(),
                radio_key_name,
                Vec::new(),
                SecretKind::RadioKey {
                    protocol: "insteon".to_string(),
                },
                SecretValue::new(RADIO_KEY.to_vec()),
                None,
            ))
            .expect("seal the radio key");
    }

    // Real HomeKit pairing store with a stable bridge identity.
    let original_pairing_id;
    let original_verifying_key;
    {
        let store = FilePairingStore::load_or_create(&pairing_path, None, SETUP_CODE)
            .expect("pairing store");
        let identity = store.bridge_identity();
        original_pairing_id = identity.pairing_id.clone();
        original_verifying_key = identity.verifying_key().to_bytes();
    }

    std::fs::write(&extra_key_path, &extra_key_bytes).expect("write extra key file");

    let kdf = BackupKdfParams::new(4_096, 1, 1).expect("small but valid Argon2id parameters");
    let request = BackupCreateRequest {
        config_path: Some(config_path.clone()),
        rooms_path: None,
        state_db_path: Some(state_db_path.clone()),
        active_flows: vec![flow.clone()],
        vault_path: Some(vault_path.clone()),
        homekit_pairing_path: Some(pairing_path.clone()),
        extra_key_files: vec![(extra_key_name.to_string(), extra_key_path.clone())],
        kdf_params: kdf,
    };

    let manifest = create_encrypted_backup(&request, BACKUP_PASSPHRASE, &archive_path)
        .expect("create the encrypted backup");
    assert_eq!(manifest.version, BACKUP_ARCHIVE_VERSION);
    assert!(manifest.has_config);
    assert!(manifest.has_state_db);
    assert!(manifest.has_vault);
    assert!(manifest.has_homekit_pairings);
    assert_eq!(manifest.flow_count, 1);
    assert_eq!(manifest.extra_key_files, vec![extra_key_name.to_string()]);

    // ---- Failure modes ---------------------------------------------------
    let restore_dir = dir.join("restored");
    std::fs::create_dir_all(&restore_dir).expect("create restore directory");
    let targets = BackupRestoreTargets {
        config_path: Some(restore_dir.join("wrath.toml")),
        rooms_path: Some(restore_dir.join("rooms.toml")),
        state_db_path: Some(restore_dir.join("state.db")),
        vault_path: Some(restore_dir.join("vault.bin")),
        homekit_pairing_path: Some(restore_dir.join("homekit-pairings.json")),
        extra_keys_dir: Some(restore_dir.join("keys")),
    };

    let wrong = restore_encrypted_backup(&archive_path, b"definitely-not-the-passphrase", &targets);
    assert!(
        wrong.is_err(),
        "a wrong passphrase must fail closed before writing anything"
    );

    let original_bytes = std::fs::read(&archive_path).expect("read archive");
    assert!(original_bytes.len() > 32);

    // Flip one byte in the AEAD tag: authentication must fail.
    let mut tampered_tag = original_bytes.clone();
    let last = tampered_tag.len() - 1;
    tampered_tag[last] ^= 0x01;
    let tampered_tag_path = dir.join("tampered-tag.wrathbk");
    std::fs::write(&tampered_tag_path, &tampered_tag).expect("write tampered tag archive");
    assert!(
        restore_encrypted_backup(&tampered_tag_path, BACKUP_PASSPHRASE, &targets).is_err(),
        "a one-byte ciphertext/tag tamper must fail AEAD verification"
    );

    // Flip one byte in the authenticated header: must also fail closed.
    let mut tampered_header = original_bytes.clone();
    tampered_header[8] ^= 0x40;
    let tampered_header_path = dir.join("tampered-header.wrathbk");
    std::fs::write(&tampered_header_path, &tampered_header).expect("write tampered header archive");
    assert!(
        restore_encrypted_backup(&tampered_header_path, BACKUP_PASSPHRASE, &targets).is_err(),
        "a one-byte header tamper must fail verification"
    );

    // ---- Successful restore ---------------------------------------------
    let report = restore_encrypted_backup(&archive_path, BACKUP_PASSPHRASE, &targets)
        .expect("restore the encrypted backup");
    assert_eq!(report.manifest, manifest);
    assert!(
        report
            .restored_flows
            .iter()
            .any(|restored| restored == &flow),
        "the restored Flow must match the archived definition exactly"
    );

    // Configuration document is byte-for-byte identical.
    let restored_config =
        std::fs::read_to_string(targets.config_path.as_ref().expect("config target"))
            .expect("read restored wrath.toml");
    assert_eq!(restored_config, config_text);

    // State database keeps the mount, the Thing-pinned Grant, the principal
    // and the Flow.
    {
        let store = StateStore::open(&StateStorage::SqliteFile(
            targets.state_db_path.clone().expect("state.db target"),
        ))
        .expect("open restored state.db");
        let restored_mount = store
            .get_thing_by_path(&lamp_path)
            .expect("read restored mount")
            .expect("the restored state.db contains the Thing mount");
        assert_eq!(restored_mount.thing_id, thing_id);

        let grants = store
            .list_grants_for_principal(&household)
            .expect("list restored Grants");
        assert!(grants.iter().any(|grant| {
            grant.target == GrantTarget::Thing(thing_id)
                && grant.effect == GrantEffect::Allow
                && grant.schema == SchemaPattern::Exact(lamp_schema.clone())
        }));

        let restored_principal = store
            .get_principal(&household)
            .expect("read restored principal")
            .expect("the restored state.db contains the principal");
        assert_eq!(restored_principal.role, PrincipalRole::Family);
        assert!(!restored_principal.revoked);

        let restored_flow = store
            .get_flow(&flow.id)
            .expect("read restored Flow")
            .expect("the restored state.db contains the Flow");
        assert_eq!(restored_flow, flow);
    }

    // Vault radio key unseals with the same passphrase.
    {
        let vault = VaultStore::encrypted_file(
            targets.vault_path.clone().expect("vault target"),
            VAULT_PASSPHRASE.as_bytes(),
        )
        .expect("open restored Vault");
        let entry = vault
            .get(&radio_key_owner, radio_key_name)
            .expect("read restored radio key")
            .expect("the restored Vault contains the radio key");
        assert!(matches!(entry.metadata.kind, SecretKind::RadioKey { .. }));
        assert_eq!(entry.value.as_bytes(), RADIO_KEY.as_slice());
    }

    // HomeKit pairing identity is preserved exactly.
    {
        let store = FilePairingStore::load_or_create(
            targets
                .homekit_pairing_path
                .clone()
                .expect("pairing target"),
            None,
            SETUP_CODE,
        )
        .expect("load restored pairing store");
        let identity = store.bridge_identity();
        assert_eq!(identity.pairing_id, original_pairing_id);
        assert_eq!(identity.verifying_key().to_bytes(), original_verifying_key);
        assert_eq!(store.setup_code(), SETUP_CODE);
    }

    // Extra key material is restored under the requested directory.
    let keys_dir = targets.extra_keys_dir.clone().expect("extra keys target");
    assert_eq!(
        std::fs::read(keys_dir.join(extra_key_name)).expect("read restored extra key"),
        extra_key_bytes
    );

    // A fresh daemon boots on the restored state and serves the HTTP API.
    let restored_boot_config = {
        let restored_dir = restore_dir.clone();
        DaemonConfig::from_toml_str_with_env(&config_toml(&restored_dir), fixture_env)
            .expect("restored configuration parses")
    };
    // The restored config's state.db and vault filenames match the restore
    // targets, so the same document boots directly on the restored files.
    let daemon = DaemonRuntime::start(restored_boot_config)
        .await
        .expect("daemon boots on the restored state");
    let health = wait_for_health(&reqwest::Client::new(), daemon.http_addr()).await;
    assert_eq!(health["status"], "ok");
    assert!(
        daemon
            .state_store()
            .get_thing_by_path(&lamp_path)
            .expect("read mount from the restored daemon")
            .is_some(),
        "the restored daemon must see the persisted Thing"
    );
    daemon.shutdown().await.expect("restored daemon shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 5: multi-user household authorisation
// ---------------------------------------------------------------------------

/// Minimal actuator Adapter: answers every Request under `/rooms/**` with an
/// acknowledgement Fact Response so the bus can confirm routing and grants.
struct MockActuatorAdapter {
    manifest: AdapterManifest,
    ack_schema: SchemaName,
}

impl MockActuatorAdapter {
    fn new(lock_schema: SchemaName, switch_schema: SchemaName, ack_schema: SchemaName) -> Self {
        let who = principal("/adapters/mock-actuator");
        let owned_prefix = path("/rooms");
        let rooms_glob = glob("/rooms/**");
        let manifest = AdapterManifest {
            name: "mock-actuator".to_string(),
            version: "0.1.0".to_string(),
            principal: who.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix,
            is_policy_adapter: false,
            schemas_emitted: vec![ack_schema.clone()],
            schemas_accepted: vec![lock_schema.clone(), switch_schema.clone()],
            bus_grants: vec![
                Grant::new(
                    who.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(rooms_glob.clone()),
                    SchemaPattern::Exact(lock_schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    who.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(rooms_glob.clone()),
                    SchemaPattern::Exact(switch_schema),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                Grant::new(
                    who.clone(),
                    BusAction::Emit,
                    GrantTarget::PathGlob(rooms_glob),
                    SchemaPattern::Exact(ack_schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
            ],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Self {
            manifest,
            ack_schema,
        }
    }
}

#[async_trait]
impl Adapter for MockActuatorAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let filter = RouteFilter::new(GrantTarget::PathGlob(glob("/rooms/**")), SchemaPattern::Any);
        let subscription = ctx.subscribe(filter, DeliveryClass::Latest { capacity: 32 });
        if *shutdown.borrow() {
            return Ok(());
        }
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                delivery = subscription.recv() => {
                    let Some(delivery) = delivery else { return Ok(()); };
                    if !matches!(delivery.event.kind, EventKind::Request { .. }) {
                        continue;
                    }
                    let ack = Event::response_to(
                        &delivery.event,
                        self.ack_schema.clone(),
                        json!({ "accepted": true }),
                        ctx.principal().clone(),
                        Origin::Adapter,
                    );
                    ctx.emit(ack)?;
                }
            }
        }
    }
}

#[tokio::test]
async fn multi_user_household_principal_auth_guest_denied_critical_admin_allowed() {
    let dir = TempDir::new();
    let lock_path = "/rooms/front-door/lock";
    let switch_path = "/rooms/living/lamp";
    let lock_schema = schema("lock@1");
    let switch_schema = schema("switch@1");
    let ack_schema = schema("actuator.ack@1");

    let daemon = DaemonRuntime::start(load_config(dir.path()))
        .await
        .expect("daemon boots on an ephemeral loopback port");

    register_schema(daemon.bus(), &lock_schema, SafetyClass::Critical);
    register_schema(daemon.bus(), &switch_schema, SafetyClass::Standard);
    register_schema(daemon.bus(), &ack_schema, SafetyClass::Standard);

    let _lock_id = daemon
        .bus()
        .paths()
        .register(
            path(lock_path),
            vec![lock_schema.clone()],
            vec![lock_schema.clone()],
        )
        .expect("mount the Critical lock Thing");
    let _switch_id = daemon
        .bus()
        .paths()
        .register(
            path(switch_path),
            vec![switch_schema.clone()],
            vec![switch_schema.clone()],
        )
        .expect("mount the Standard switch Thing");

    daemon
        .supervisor()
        .start_root_adapter(Arc::new(MockActuatorAdapter::new(
            lock_schema.clone(),
            switch_schema.clone(),
            ack_schema.clone(),
        )) as Arc<dyn Adapter>)
        .expect("start the mock actuator Adapter");

    // Mint household principals directly in StateStore WITHOUT manually copying
    // grants into the live GrantTable — verifies H1 (live minting works immediately
    // over HTTP without a restart) and H2 (Guest comfort grants follow Things!).
    let alice = principal("/principals/alice");
    let bob = principal("/principals/bob");
    let jarvis = principal("/principals/jarvis");
    let admin = daemon
        .state_store()
        .mint_principal(alice.clone(), PrincipalRole::Admin, "Alice")
        .expect("mint Admin");
    let guest = daemon
        .state_store()
        .mint_principal(bob.clone(), PrincipalRole::Guest, "Bob")
        .expect("mint Guest");
    let agent = daemon
        .state_store()
        .mint_principal(jarvis.clone(), PrincipalRole::Agent, "Jarvis")
        .expect("mint Agent");

    // Let the mock Adapter attach its Route before the first request.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Bearer tokens are never stored verbatim: only their SHA-256 digests.
    daemon.sync_state().expect("checkpoint state.db");
    let db_bytes = std::fs::read(dir.join("state.db")).expect("read raw state.db bytes");
    for token in [
        &admin.bearer_token,
        &guest.bearer_token,
        &agent.bearer_token,
    ] {
        assert!(
            !contains_bytes(&db_bytes, token.as_bytes()),
            "raw state.db must never contain a plaintext bearer token"
        );
    }
    assert!(
        !contains_bytes(&db_bytes, b"wrath_p_"),
        "raw state.db must not contain the plaintext principal token prefix"
    );

    let client = reqwest::Client::new();
    let addr = daemon.http_addr();

    // Guest -> Critical lock: denied.
    let (status, outcome, reason) =
        request_outcome(&client, addr, &guest.bearer_token, lock_path, "lock@1").await;
    assert!(
        (status == 200 && outcome == "rejection" && reason.as_deref() == Some("denied"))
            || status == 403,
        "a Guest must be denied a Critical lock request (got HTTP {status}, outcome \
         '{outcome}', reason {reason:?})"
    );

    // Guest -> Standard switch: allowed and answered (proves H1 live mint + H2 follow_new).
    let (status, outcome, _) =
        request_outcome(&client, addr, &guest.bearer_token, switch_path, "switch@1").await;
    assert_eq!(status, 200, "Guest switch request should reach the Adapter");
    assert_eq!(
        outcome, "response",
        "a Guest must be allowed a Standard switch request"
    );

    // Admin -> Critical lock: allowed and answered (minted after lock mount -> covered!).
    let (status, outcome, _) =
        request_outcome(&client, addr, &admin.bearer_token, lock_path, "lock@1").await;
    assert_eq!(status, 200, "Admin lock request should reach the Adapter");
    assert_eq!(
        outcome, "response",
        "an Admin must be allowed a Critical lock request"
    );

    // Revoking the Guest ONLY in durable StateStore (simulating `wrathd principal revoke`)
    // immediately rejects new HTTP calls AND triggers the background revocation watcher
    // to bump GrantEpoch and clear live GrantTable grants (H1 regression!).
    let epoch_before = daemon.bus().grants().current_epoch(&bob);
    daemon
        .state_store()
        .revoke_principal(&bob)
        .expect("revoke the Guest principal");

    let (status, outcome, _) =
        request_outcome(&client, addr, &guest.bearer_token, switch_path, "switch@1").await;
    assert_eq!(
        status, 401,
        "a revoked Guest token must be rejected with 401 (got outcome '{outcome}')"
    );

    // Wait up to 1s for the background revocation watcher to bump GrantEpoch on the live bus.
    let mut epoch_bumped = false;
    for _ in 0..20 {
        if daemon.bus().grants().current_epoch(&bob) > epoch_before
            && !daemon.bus().grants().has_any_grants(&bob)
        {
            epoch_bumped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        epoch_bumped,
        "revocation in StateStore must propagate to the live GrantTable and advance GrantEpoch"
    );

    daemon.shutdown().await.expect("clean shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 6: read-only Home Assistant mirroring
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ha_bridge_read_only_mirrors_inbound_states_and_blocks_outbound_writes() {
    let dir = TempDir::new();
    let mock = MockHaServer::start("fixture-ha-token").await;
    mock.set_states(vec![
        HaStateObject::new("light.kitchen_lamp", "on", json!({ "brightness": 255 })),
        HaStateObject::new("switch.hall_fan", "on", json!({})),
    ]);

    let config = DaemonConfig::from_toml_str_with_env(
        &ha_bridge_read_only_config_toml(dir.path(), &mock.ws_url()),
        fixture_env,
    )
    .expect("the read-only HA mirror configuration parses and validates");
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon boots with a read-only Home Assistant bridge");

    assert_eq!(daemon.safety_profile(), SafetyProfile::SideBySideReadonly);
    assert_eq!(daemon.ha_bridge_read_only(), Some(true));
    assert!(daemon.enabled_adapters().contains(&"ha_bridge"));

    // Bounded wait for the real WebSocket handshake + initial state sync.
    let synced = wait_for_bridge_synced(&daemon).await;
    assert!(
        matches!(synced, BridgeStatus::Synced { thing_count, .. } if thing_count >= 2),
        "the bridge must mirror both seeded states, got {synced:?}"
    );

    // Every seeded Home Assistant entity is mounted as a Thing under /ha/**.
    let mounted = daemon.bus().paths().match_glob(&glob("/ha/**"));
    let (lamp_path, _lamp_thing) = mounted
        .iter()
        .find(|(mounted_path, _)| mounted_path.as_str().contains("kitchen_lamp"))
        .cloned()
        .expect("the read-only bridge must mount light.kitchen_lamp under /ha");
    assert!(
        mounted
            .iter()
            .any(|(mounted_path, _)| mounted_path.as_str().contains("hall_fan")),
        "the read-only bridge must mount the seeded switch.hall_fan, got {mounted:?}"
    );

    // Subscribe before pushing so the live state_changed is observed, not replayed.
    let switch_schema = schema("switch@1");
    let switch_sub = observer_on(
        daemon.bus(),
        &principal("/observers/ha-readonly"),
        "/ha/**",
        &switch_schema,
    );

    // A live Home Assistant state_changed is mirrored as a switch@1 Wrath Fact.
    mock.push_state_changed(HaStateObject::new("light.kitchen_lamp", "off", json!({})));
    let mirrored = recv_event(&switch_sub, Duration::from_secs(5))
        .await
        .expect("the read-only mirror must emit a mirrored switch@1 Fact");
    assert_eq!(mirrored.schema, switch_schema);
    assert_eq!(mirrored.kind, EventKind::Fact);
    assert_eq!(mirrored.path, lamp_path);
    assert_eq!(
        mirrored.payload["on"],
        json!(false),
        "the mirrored switch Fact must reflect the live off state: {:?}",
        mirrored.payload
    );

    // An authenticated root write must be rejected by the bus/manifest firewall,
    // and nothing may ever reach Home Assistant as a call_service frame.
    let client = reqwest::Client::new();
    let body = post_bus_request(
        &client,
        daemon.http_addr(),
        daemon.root_token(),
        lamp_path.as_str(),
        &switch_schema,
        json!({ "on": true }),
        2_000,
    )
    .await;
    assert_eq!(
        outcome_kind(&body),
        "rejection",
        "a read-only mirror must reject outbound switch writes, got: {body}"
    );
    assert!(
        mock.recorded_service_calls().is_empty(),
        "the read-only bridge must never send call_service frames to Home Assistant, recorded: {:?}",
        mock.recorded_service_calls()
    );
    assert_eq!(
        daemon.ha_bridge_blocked_writes(),
        0,
        "the bus firewall must reject the write before any frame reaches the wire firewall"
    );

    // S1-03 / S1-16: the runtime itself refuses to start a writable Adapter while
    // the node is running side-by-side in read-only mode.
    let writable = daemon.start_adapter(Arc::new(MockActuatorAdapter::new(
        schema("lock@1"),
        schema("switch@1"),
        schema("actuator.ack@1"),
    )) as Arc<dyn Adapter>);
    let rejection = writable.expect_err(
        "a writable Adapter must be rejected under safety_profile = side_by_side_readonly",
    );
    assert!(
        rejection.to_string().contains("side_by_side_readonly"),
        "the rejection must name the active safety profile, got: {rejection}"
    );

    mock.shutdown();
    daemon.shutdown().await.expect("clean shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 7: guided setup from discovery to Vault seal and ephemeral privacy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn guided_setup_flow_from_discovery_found_to_vault_seal_and_ephemeral_privacy() {
    let dir = TempDir::new();
    let (hue_addr, hue_server) = spawn_mock_hue_bridge().await;

    let config =
        DaemonConfig::from_toml_str_with_env(&guided_setup_config_toml(dir.path()), fixture_env)
            .expect("the guided setup configuration parses and validates");
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon boots with guided setup and discovery enabled");

    for adapter in ["state", "vault", "recorder", "discovery", "setup", "http"] {
        assert!(
            daemon.enabled_adapters().contains(&adapter),
            "the guided setup scenario requires the '{adapter}' Adapter"
        );
    }

    // The test plays the LAN listener's role: mount a fixture Path under the discovery
    // namespace and emit the two discovery.found@1 Facts from the trusted discovery
    // principal so the setup Adapter's scoped discovery check accepts them (S1-11).
    let fixture_path = path("/adapters/discovery/candidates/e2e");
    let found_schema = schema("discovery.found@1");
    let fixture_thing = daemon
        .bus()
        .paths()
        .register(fixture_path.clone(), vec![found_schema.clone()], Vec::new())
        .expect("mount the discovery fixture Path");
    let discovery_principal = principal("/adapters/discovery");
    grant_everything(daemon.bus(), &discovery_principal);
    wait_for_schema(daemon.bus(), &found_schema).await;

    for payload in [
        hue_discovery_payload(hue_addr.port()),
        home_assistant_discovery_payload(8123),
    ] {
        let event = Event::fact(
            fixture_thing,
            fixture_path.clone(),
            found_schema.clone(),
            serde_json::to_value(&payload).expect("discovery payload serializes"),
            discovery_principal.clone(),
            Origin::Adapter,
        );
        daemon.bus().emit(event).expect("emit discovery.found@1");
    }

    let client = reqwest::Client::new();
    let addr = daemon.http_addr();
    let root = daemon.root_token();

    let list = wait_for_setup_candidates(&client, addr, root).await;
    let candidates = list["discovered_candidates"]
        .as_array()
        .expect("discovered_candidates is an array");
    let hue_candidate = candidates
        .iter()
        .find(|candidate| candidate["fingerprint"] == HUE_CANDIDATE_FINGERPRINT)
        .expect("the Hue candidate is listed");
    assert_eq!(hue_candidate["flow_kind"], "philips_hue");
    assert!(
        candidates.iter().any(|candidate| {
            candidate["flow_kind"] == "home_assistant_mirror"
                && candidate["fingerprint"] == HA_CANDIDATE_FINGERPRINT
        }),
        "the Home Assistant candidate must be listed as a mirror flow: {list}"
    );

    // -- Philips Hue link-button flow ---------------------------------------
    let started = setup_request(
        &client,
        addr,
        root,
        &schema_flow_start(),
        json!({ "candidate_fingerprint": HUE_CANDIDATE_FINGERPRINT }),
        5_000,
    )
    .await;
    let hue_started = outcome_payload(&started);
    assert_eq!(hue_started["status"], "awaiting_input");
    let hue_flow_id = hue_started["flow_id"]
        .as_str()
        .expect("the Hue flow id")
        .to_string();

    let hue_step1 = setup_request(
        &client,
        addr,
        root,
        &schema_flow_step(),
        json!({
            "flow_id": hue_flow_id,
            "inputs": {
                "base_url": format!("http://127.0.0.1:{}", hue_addr.port()),
                "allow_insecure_http": true,
                "timeout_secs": 5,
            }
        }),
        15_000,
    )
    .await;
    assert_eq!(outcome_payload(&hue_step1)["status"], "awaiting_input");

    let hue_step2 = setup_request(
        &client,
        addr,
        root,
        &schema_flow_step(),
        json!({
            "flow_id": hue_flow_id,
            "inputs": { "confirm_link_button": true }
        }),
        20_000,
    )
    .await;
    let hue_completed = outcome_payload(&hue_step2);
    assert_eq!(
        hue_completed["status"], "completed",
        "the Hue guided setup flow did not complete: {hue_step2}"
    );
    let hue_handles = hue_completed["vault_handles"]
        .as_array()
        .expect("vault_handles is an array");
    let hue_instance = hue_completed["config_summary"]["instance_id"]
        .as_str()
        .expect("the Hue flow records its instance_id");
    let application_key_name = instance_secret_name(
        HUE_SECRET_PREFIX,
        hue_instance,
        HUE_APPLICATION_KEY_SECRET_NAME,
    );
    let client_key_name =
        instance_secret_name(HUE_SECRET_PREFIX, hue_instance, HUE_CLIENT_KEY_SECRET_NAME);
    let application_key_handle = vault_handle(HUE_ADAPTER_ID, &application_key_name);
    let client_key_handle = vault_handle(HUE_ADAPTER_ID, &client_key_name);
    assert!(
        hue_handles
            .iter()
            .any(|handle| handle == &application_key_handle),
        "the Hue flow must report the instance-scoped application_key handle, got {hue_handles:?}"
    );
    assert!(
        hue_handles
            .iter()
            .any(|handle| handle == &client_key_handle),
        "the Hue flow must report the instance-scoped client_key handle, got {hue_handles:?}"
    );
    assert!(
        application_key_name.contains(hue_instance),
        "the sealed application key name must be scoped to instance '{hue_instance}'"
    );
    assert!(
        client_key_name.contains(hue_instance),
        "the sealed client key name must be scoped to instance '{hue_instance}'"
    );

    let hue_json = serde_json::to_string(&hue_step2).expect("serialize the Hue setup response");
    assert!(
        !hue_json.contains(HUE_APPLICATION_KEY),
        "the Hue application key must never be echoed in a setup response"
    );
    assert!(
        !hue_json.contains(HUE_CLIENT_KEY),
        "the Hue client key must never be echoed in a setup response"
    );

    {
        let vault = daemon
            .vault_store()
            .expect("the guided setup scenario enables the Vault");
        let entry = vault
            .get(&principal(HUE_ADAPTER_ID), &application_key_name)
            .expect("read the sealed Hue application key")
            .expect("the Vault holds the instance-scoped Hue application key");
        assert_eq!(entry.value.as_bytes(), HUE_APPLICATION_KEY.as_bytes());
        let client_entry = vault
            .get(&principal(HUE_ADAPTER_ID), &client_key_name)
            .expect("read the sealed Hue client key")
            .expect("the Vault holds the instance-scoped Hue client key");
        assert_eq!(client_entry.value.as_bytes(), HUE_CLIENT_KEY.as_bytes());
    }

    // -- Home Assistant side-by-side mirror flow ----------------------------
    let started = setup_request(
        &client,
        addr,
        root,
        &schema_flow_start(),
        json!({ "flow_kind": "home_assistant_mirror" }),
        5_000,
    )
    .await;
    let ha_flow_id = outcome_payload(&started)["flow_id"]
        .as_str()
        .expect("the Home Assistant flow id")
        .to_string();

    // S1-01: root may drive the flow over HTTP but must never passively see the
    // ephemeral `setup.flow.step@1` Events on its own observer/SSE stream.
    let root_step_observer = root_any_observer(daemon.bus());

    let ha_step1 = setup_request(
        &client,
        addr,
        root,
        &schema_flow_step(),
        json!({
            "flow_id": ha_flow_id,
            "inputs": {
                "ws_url": "ws://127.0.0.1:8123/api/websocket",
                "read_only": true,
            }
        }),
        5_000,
    )
    .await;
    assert_eq!(outcome_payload(&ha_step1)["status"], "awaiting_input");

    let ha_step2 = setup_request(
        &client,
        addr,
        root,
        &schema_flow_step(),
        json!({
            "flow_id": ha_flow_id,
            "inputs": { "token": HA_E2E_TOKEN }
        }),
        5_000,
    )
    .await;
    let ha_completed = outcome_payload(&ha_step2);
    assert_eq!(
        ha_completed["status"], "completed",
        "the Home Assistant mirror flow did not complete: {ha_step2}"
    );
    assert_eq!(ha_completed["config_summary"]["read_only"], json!(true));
    let ha_json = serde_json::to_string(&ha_step2).expect("serialize the HA setup response");
    assert!(
        !ha_json.contains(HA_E2E_TOKEN),
        "the Home Assistant token must never be echoed in a setup response"
    );

    let ha_instance = ha_completed["config_summary"]["instance_id"]
        .as_str()
        .expect("the Home Assistant flow records its instance_id");
    let ha_secret_name = instance_secret_name(HA_SECRET_PREFIX, ha_instance, HA_TOKEN_SECRET_NAME);
    let ha_handle = vault_handle(HA_BRIDGE_ADAPTER_ID, &ha_secret_name);
    assert!(
        ha_completed["vault_handles"]
            .as_array()
            .is_some_and(|handles| handles.iter().any(|handle| handle == &ha_handle)),
        "the HA flow must report the instance-scoped token handle, got {}",
        ha_completed["vault_handles"]
    );

    {
        let vault = daemon
            .vault_store()
            .expect("the guided setup scenario enables the Vault");
        let entry = vault
            .get(&principal(HA_BRIDGE_ADAPTER_ID), &ha_secret_name)
            .expect("read the sealed Home Assistant token")
            .expect("the Vault holds the instance-scoped Home Assistant token");
        assert_eq!(entry.value.as_bytes(), HA_E2E_TOKEN.as_bytes());
    }

    // Drain everything the root observer saw during both HA steps and prove that
    // not a single ephemeral step Event leaked to it.
    let mut root_step_events = 0usize;
    while let Some(event) = recv_event(&root_step_observer, Duration::from_millis(300)).await {
        if event.schema == schema_flow_step() {
            root_step_events += 1;
        }
    }
    assert_eq!(
        root_step_events, 0,
        "root must never receive setup.flow.step@1: /adapters/setup still answers the Request, \
         but the ephemeral step itself is Deny-Receive for every other principal"
    );

    // -- Invariant 11: ephemeral privacy ------------------------------------
    // First wait until the Recorder has ingested a non-ephemeral setup Event so
    // the "zero step Events" check is not a race against its writer queue.
    wait_for_recorded_schema(&daemon, &schema("setup.flow.state@1")).await;
    let recorder = daemon
        .recorder_handle()
        .expect("the guided setup scenario enables the Recorder");
    let response = recorder
        .recorder()
        .store()
        .query(&RecorderQueryRequest {
            schema: Some(schema_flow_step()),
            ..RecorderQueryRequest::default()
        })
        .expect("Recorder query for setup.flow.step@1");
    assert!(
        response.events.is_empty(),
        "setup.flow.step@1 is ephemeral and must never be stored by the Recorder, found {} Event(s)",
        response.events.len()
    );

    daemon.sync_state().expect("checkpoint durable state");
    daemon.shutdown().await.expect("clean shutdown");
    hue_server.abort();

    // The raw on-disk Recorder database (and its WAL, when present) must never
    // contain a sealed setup credential either.
    let recorder_path = dir.join("recorder.db");
    let mut raw = std::fs::read(&recorder_path).expect("read the raw recorder database");
    if let Ok(wal) = std::fs::read(dir.join("recorder.db-wal")) {
        raw.extend_from_slice(&wal);
    }
    assert!(
        contains_bytes(&raw, b"setup.flow.state@1"),
        "the privacy scan must cover a recorder database that really stored guided setup Events"
    );
    for secret in [HA_E2E_TOKEN, HUE_APPLICATION_KEY, HUE_CLIENT_KEY] {
        assert!(
            !contains_bytes(&raw, secret.as_bytes()),
            "the raw recorder database must never contain a sealed setup credential"
        );
    }
}

// ---------------------------------------------------------------------------
// Scenario 8: every local Adapter plus dynamic Adapter lifecycle
// ---------------------------------------------------------------------------

#[tokio::test]
async fn daemon_boots_all_local_adapters_and_supports_dynamic_adapter_lifecycle() {
    let dir = TempDir::new();
    let config = DaemonConfig::from_toml_str_with_env(
        &all_local_adapters_config_toml(dir.path()),
        fixture_env,
    )
    .expect("the all-local-adapter configuration parses and validates");
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon boots with every local Adapter enabled");

    assert!(
        daemon.failed_critical_adapters().is_empty(),
        "startup reported failed critical Adapters: {:?}",
        daemon.failed_critical_adapters()
    );

    for adapter in [
        "state",
        "vault",
        "recorder",
        "clock",
        "sun",
        "flows",
        "discovery",
        "setup",
        "notify",
        "presence",
        "energy",
        "http",
    ] {
        assert!(
            daemon.enabled_adapters().contains(&adapter),
            "the all-local boot must enable '{adapter}', got {:?}",
            daemon.enabled_adapters()
        );
    }
    for adapter in [
        "ha_bridge",
        "hue",
        "lutron",
        "insteon",
        "homekit",
        "homekit_controller",
        "mqtt",
        "esphome",
        "zwave",
        "matter",
        "aladdin",
        "federation",
    ] {
        assert!(
            !daemon.enabled_adapters().contains(&adapter),
            "the disabled Adapter '{adapter}' must not boot"
        );
    }

    // Dynamic lifecycle through the supervisor's public API: start, observe,
    // then stop and confirm the Adapter leaves the running set.
    let lock_schema = schema("lock@1");
    let switch_schema = schema("switch@1");
    let ack_schema = schema("actuator.ack@1");
    register_schema(daemon.bus(), &lock_schema, SafetyClass::Critical);
    register_schema(daemon.bus(), &switch_schema, SafetyClass::Standard);
    register_schema(daemon.bus(), &ack_schema, SafetyClass::Standard);

    let actuator: Arc<dyn Adapter> = Arc::new(MockActuatorAdapter::new(
        lock_schema,
        switch_schema,
        ack_schema,
    ));
    let actuator_principal = daemon
        .start_adapter(actuator)
        .expect("a dynamically started Adapter boots through the supervisor");
    let status = daemon
        .adapter_status(&actuator_principal)
        .expect("the dynamically started Adapter is supervised");
    assert!(
        matches!(status, AdapterStatus::Running | AdapterStatus::Starting),
        "unexpected status right after start: {status:?}"
    );

    assert!(
        daemon.stop_adapter(&actuator_principal),
        "stopping a supervised Adapter returns true"
    );
    let mut retired = false;
    for _ in 0..80 {
        match daemon.adapter_status(&actuator_principal) {
            None | Some(AdapterStatus::Stopped) => {
                retired = true;
                break;
            }
            Some(AdapterStatus::Running | AdapterStatus::Starting)
            | Some(AdapterStatus::Failed { .. }) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
    assert!(
        retired,
        "the stopped Adapter must leave the running set (last: {:?})",
        daemon.adapter_status(&actuator_principal)
    );

    daemon.shutdown().await.expect("clean shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 9: Notify Vault secret resolution and fail-closed startup
// ---------------------------------------------------------------------------

#[tokio::test]
async fn notify_local_webhook_resolves_hmac_key_from_vault_and_fails_closed_when_missing() {
    let dir = TempDir::new();
    let notify_owner = principal("/adapters/notify");
    let secret_name = "hook.hmac";
    let hmac_key = b"wrath-e2e-webhook-hmac-key-0123456789";

    {
        let vault = VaultStore::encrypted_file(dir.join("vault.bin"), VAULT_PASSPHRASE.as_bytes())
            .expect("create the encrypted Vault");
        vault
            .put(SecretEntry::new(
                notify_owner,
                secret_name,
                Vec::new(),
                SecretKind::HmacSigningKey,
                SecretValue::new(hmac_key.to_vec()),
                None,
            ))
            .expect("seal the webhook HMAC key");
    }

    let config = DaemonConfig::from_toml_str_with_env(
        &notify_vault_config_toml(dir.path(), "secret://adapters/notify/hook.hmac"),
        fixture_env,
    )
    .expect("the Vault-backed Notify configuration parses and validates");
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("the Notify Adapter resolves its HMAC key from the Vault");
    assert!(
        daemon.enabled_adapters().contains(&"notify"),
        "the Vault-backed webhook channel must boot, got {:?}",
        daemon.enabled_adapters()
    );
    daemon.shutdown().await.expect("clean shutdown");

    // A handle with no sealed secret fails the Notify integration closed: it never runs,
    // but it no longer takes the rest of the hub down with it.
    let missing_dir = TempDir::new();
    let missing = DaemonConfig::from_toml_str_with_env(
        &notify_vault_config_toml(missing_dir.path(), "secret://adapters/notify/absent.hmac"),
        fixture_env,
    )
    .expect("the missing-secret configuration still parses");
    let daemon = DaemonRuntime::start(missing)
        .await
        .expect("a broken integration never aborts the hub");
    assert!(
        !daemon.enabled_adapters().contains(&"notify"),
        "the Notify integration must not run without its secret"
    );
    assert!(
        daemon
            .adapter_status(&principal("/adapters/notify"))
            .is_none_or(|status| !matches!(status, AdapterStatus::Running)),
        "no Notify Adapter may be left running"
    );
    let status = daemon
        .integrations()
        .get("notify")
        .cloned()
        .expect("notify is reported");
    assert_eq!(status.state, IntegrationState::Retrying);
    assert_eq!(
        status.message.as_deref(),
        Some("A saved sign-in it needs is missing from the vault")
    );
    daemon.shutdown().await.expect("clean shutdown");
}

/// An integration that cannot start is reported on `/system/integrations/<id>` as a
/// retained `integration.status@1` Fact while the hub keeps serving.
#[tokio::test]
async fn failing_integration_is_isolated_and_published_as_retained_status() {
    let dir = TempDir::new();
    let raw = format!(
        "{}\n[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"${{WRATH_HUE_APP_KEY}}\"\npinned_ca_pem_path = \"{}/missing-ca.pem\"\n",
        config_toml(dir.path()),
        dir.path().display()
    );
    let config =
        DaemonConfig::from_toml_str_with_env(&raw, fixture_env).expect("configuration is valid");
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("the hub starts even though Hue cannot");

    let client = reqwest::Client::new();
    wait_for_health(&client, daemon.http_addr()).await;
    assert!(daemon.failed_critical_adapters().is_empty());
    assert!(!daemon.enabled_adapters().contains(&"hue"));
    assert!(daemon.enabled_adapters().contains(&"sun"));

    let hue = daemon.integrations().get("hue").cloned().expect("hue is reported");
    assert_eq!(hue.name, "Philips Hue");
    assert_eq!(hue.state, IntegrationState::Retrying);
    assert!(hue.retry_at_ms.is_some_and(|at| at > hue.since_ms));

    // Root subscribes with retained replay: the latest status of every integration
    // arrives first, then live changes.
    let statuses = daemon.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(glob("/system/integrations/**")),
            SchemaPattern::Exact(schema("integration.status@1")),
        )
        .with_retained(true),
        DeliveryClass::Latest { capacity: 64 },
    ));
    let mut latest: std::collections::BTreeMap<String, Value> = Default::default();
    while !(latest.get("hue").is_some_and(|p| p["state"] == "retrying")
        && latest.get("sun").is_some_and(|p| p["state"] == "running"))
    {
        let event = recv_event(&statuses, Duration::from_secs(10))
            .await
            .expect("integration status Facts are published");
        let id = event.payload["id"].as_str().unwrap_or_default().to_string();
        assert_eq!(event.path.as_str(), format!("/system/integrations/{id}"));
        latest.insert(id, event.payload);
    }
    let retained = &latest["hue"];
    assert_eq!(retained["name"], "Philips Hue");
    assert!(retained["message"].is_string());
    assert!(retained["retry_at_ms"].is_i64());
    assert_eq!(latest["sun"]["name"], "Sunrise and sunset");

    // The hub keeps serving, and its health says one integration is not working.
    let health: Value = client
        .get(http_url(daemon.http_addr(), "/v1/health"))
        .send()
        .await
        .expect("GET /v1/health")
        .json()
        .await
        .expect("health JSON");
    assert_eq!(health["status"], "degraded");
    assert!(health["integrations"]["failed"].as_u64() >= Some(1));

    daemon.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn mqtt_with_an_unreachable_broker_reads_as_not_working() {
    let dir = TempDir::new();
    // Nothing listens on this port.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = closed.local_addr().expect("addr").port();
    drop(closed);
    let raw = format!(
        "{}\n[mqtt]\nenabled = true\nhost = \"127.0.0.1\"\nport = {port}\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
        config_toml(dir.path())
    );
    let config =
        DaemonConfig::from_toml_str_with_env(&raw, fixture_env).expect("configuration is valid");
    let daemon = DaemonRuntime::start(config).await.expect("the hub starts");

    let mut board = daemon.integration_watcher();
    let mqtt = tokio::time::timeout(
        Duration::from_secs(20),
        board.wait_for(|board| {
            board
                .get("mqtt")
                .is_some_and(|status| status.state == IntegrationState::Retrying)
        }),
    )
    .await
    .expect("MQTT reads as not working")
    .expect("board open")
    .get("mqtt")
    .cloned()
    .expect("mqtt status");
    assert_eq!(
        mqtt.message.as_deref(),
        Some("Could not connect: nothing is answering at the MQTT broker's address")
    );
    assert!(mqtt.problem_line(mqtt.since_ms).is_some());

    // The retained status Fact says the same.
    let statuses = daemon.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(path("/system/integrations/mqtt")),
            SchemaPattern::Exact(schema("integration.status@1")),
        )
        .with_retained(true),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let mut latest = Value::Null;
    while latest["state"] != "retrying" {
        latest = recv_event(&statuses, Duration::from_secs(10))
            .await
            .expect("the status Fact is published")
            .payload;
    }
    assert_eq!(latest["message"], "Could not connect: nothing is answering at the MQTT broker's address");

    daemon.shutdown().await.expect("clean shutdown");
}

#[tokio::test]
async fn a_recorder_that_cannot_open_its_database_leaves_the_hub_up_and_says_so() {
    let dir = TempDir::new();
    // A plain file where the history database's folder should be: the recorder cannot start.
    std::fs::write(dir.path().join("not-a-folder"), b"x").expect("write blocker file");
    let raw = config_toml(dir.path()).replace(
        &format!("db_path = \"{}/recorder.db\"", dir.path().display()),
        &format!("db_path = \"{}/not-a-folder/recorder.db\"", dir.path().display()),
    );
    let config =
        DaemonConfig::from_toml_str_with_env(&raw, fixture_env).expect("configuration is valid");
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("the hub starts even though activity history cannot");

    let client = reqwest::Client::new();
    wait_for_health(&client, daemon.http_addr()).await;
    assert!(daemon.failed_critical_adapters().is_empty());
    assert!(daemon.recorder_handle().is_none());
    assert!(daemon.enabled_adapters().contains(&"flows"));
    assert!(daemon.enabled_adapters().contains(&"clock"));

    let recorder = daemon
        .integrations()
        .get("recorder")
        .cloned()
        .expect("the failed part is on the status board");
    assert_eq!(recorder.name, "Activity history");
    assert_eq!(recorder.state, IntegrationState::Failed);
    let message = recorder.message.clone().unwrap_or_default();
    assert!(message.starts_with("Activity is not being recorded: "), "{message}");
    assert!(message.ends_with("Check [recorder] db_path, then restart the hub"), "{message}");
    assert!(recorder.problem_line(recorder.since_ms).is_some());
    // Healthy hub parts are not listed as integrations.
    assert!(!daemon.integrations().contains_key("flows"));
    assert!(!daemon.integrations().contains_key("clock"));

    let statuses = daemon.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(path("/system/integrations/recorder")),
            SchemaPattern::Exact(schema("integration.status@1")),
        )
        .with_retained(true),
        DeliveryClass::Latest { capacity: 8 },
    ));
    let event = recv_event(&statuses, Duration::from_secs(10))
        .await
        .expect("the status Fact is published");
    assert_eq!(event.payload["state"], "failed");
    assert_eq!(event.payload["name"], "Activity history");

    daemon.shutdown().await.expect("clean shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 10: the newer built-in Adapter sections boot together and restart
// ---------------------------------------------------------------------------

/// Configuration for Scenario 10: the standard fixture document (Vault, Recorder,
/// Clock, Sun, Flows) plus the passive `diagnostics` Adapter, the `helpers`
/// Adapter, the modular `config` Adapter and the encrypted `backup` Adapter, all
/// enabled at once.
fn builtin_sections_config_toml(dir: &FsPath) -> String {
    let base = config_toml(dir);
    let dir = dir.display();
    format!(
        r#"{base}
[diagnostics]
enabled = true
owned_prefix = "/adapters/diagnostics"
stale_after_ms = 60000
offline_after_ms = 600000
evaluate_interval_ms = 1000
system_health_every_ticks = 1
max_tracked = 256
max_bundle_bytes = 262144
offline_expiry_multiple = 24

[config]
enabled = true
root = "{dir}/config"

[backup]
enabled = true
archive_dir = "{dir}/backups"
key_id = "e2e-backup-key"
passphrase = "${{WRATH_BACKUP_PASSPHRASE}}"
retention_keep = 3
include_recorder = false
owned_prefix = "/adapters/backup"

[helpers]
enabled = true
adapter_name = "helpers"
owned_prefix = "/helpers"
max_clock_skew_secs = 300

[[helpers.input_booleans]]
path = "/helpers/inputs/e2e-guest-mode"
name = "E2E guest mode"
initial = false

[[helpers.counters]]
path = "/helpers/counters/e2e-door-cycles"
name = "E2E door cycles"
initial = 0
step = 1
"#
    )
}

#[tokio::test]
async fn daemon_boots_diagnostics_helpers_config_and_backup_together_and_restarts() {
    let dir = TempDir::new();

    // ---- First boot -------------------------------------------------------
    let config = DaemonConfig::from_toml_str_with_env(
        &builtin_sections_config_toml(dir.path()),
        fixture_env,
    )
    .expect("the built-in section configuration parses and validates");
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon boots with diagnostics, helpers, config and backup enabled together");

    assert!(
        daemon.failed_critical_adapters().is_empty(),
        "startup reported failed critical Adapters: {:?}",
        daemon.failed_critical_adapters()
    );
    for adapter in ["diagnostics", "helpers", "config", "backup"] {
        assert!(
            daemon.enabled_adapters().contains(&adapter),
            "the built-in section boot must enable '{adapter}', got {:?}",
            daemon.enabled_adapters()
        );
    }

    daemon.sync_state().expect("checkpoint durable state");
    daemon.shutdown().await.expect("clean shutdown");

    // ---- Second boot over the same data directory --------------------------
    // State must persist cleanly: no duplicate mount, no lingering lock, no
    // adapter that refuses to start a second time.
    let restarted_config = DaemonConfig::from_toml_str_with_env(
        &builtin_sections_config_toml(dir.path()),
        fixture_env,
    )
    .expect("the same configuration still parses and validates");
    let restarted = DaemonRuntime::start(restarted_config)
        .await
        .expect("a second boot over the same data directory must succeed");

    assert!(
        restarted.failed_critical_adapters().is_empty(),
        "the second boot reported failed critical Adapters: {:?}",
        restarted.failed_critical_adapters()
    );
    for adapter in ["diagnostics", "helpers", "config", "backup"] {
        assert!(
            restarted.enabled_adapters().contains(&adapter),
            "the second boot must enable '{adapter}', got {:?}",
            restarted.enabled_adapters()
        );
    }

    restarted.shutdown().await.expect("second daemon shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 11: side-by-side readonly accepts the passive newer sections
// ---------------------------------------------------------------------------

/// Configuration for Scenario 11: the passive `diagnostics` and `calendar`
/// sections under `side_by_side_readonly`. The calendar feed origin is a loopback
/// documentation endpoint, so no test ever leaves the host.
fn readonly_passive_sections_config_toml(dir: &FsPath) -> String {
    let dir = dir.display();
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-readonly-passive"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"
safety_profile = "side_by_side_readonly"

[diagnostics]
enabled = true
owned_prefix = "/adapters/diagnostics"

[calendar]
enabled = true
name = "calendar"
owned_prefix = "/calendar"
api_base_url = "https://127.0.0.1:9"
feed_path = "/calendar.ics"
allowed_cidrs = ["127.0.0.1/32"]
clock_glob = "/adapters/clock/**"
request_timeout_secs = 10
"#
    )
}

#[tokio::test]
async fn side_by_side_readonly_accepts_diagnostics_and_calendar_and_boots() {
    let dir = TempDir::new();
    let config = DaemonConfig::from_toml_str_with_env(
        &readonly_passive_sections_config_toml(dir.path()),
        fixture_env,
    )
    .expect("diagnostics and calendar are passive, so side_by_side_readonly must accept them");
    assert_eq!(
        config.daemon.safety_profile,
        SafetyProfile::SideBySideReadonly
    );

    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon boots read-only with diagnostics and calendar enabled");
    assert_eq!(daemon.safety_profile(), SafetyProfile::SideBySideReadonly);
    assert!(
        daemon.failed_critical_adapters().is_empty(),
        "startup reported failed critical Adapters: {:?}",
        daemon.failed_critical_adapters()
    );
    for adapter in ["diagnostics", "calendar"] {
        assert!(
            daemon.enabled_adapters().contains(&adapter),
            "the read-only boot must enable '{adapter}', got {:?}",
            daemon.enabled_adapters()
        );
    }

    daemon.shutdown().await.expect("clean shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 12: side-by-side readonly refuses every write-capable newer section
// ---------------------------------------------------------------------------

/// One enabled write/actuating newer section per case. Each document is fully
/// valid on its own — every `${ENV_VAR}` secret placeholder expands, every
/// egress allowlist names exactly one of `allowed_hosts` / `allowed_cidrs`, and
/// every per-section rule is satisfied — so the safety profile is the only thing
/// that can reject it.
const NEW_WRITE_ADAPTER_SECTIONS: &[(&str, &str)] = &[
    ("config", "[config]\nenabled = true\n"),
    (
        "backup",
        // The backup Adapter archives a fixed bundle under daemon.data_dir, so a
        // valid document must also place state.db and vault.bin where it looks.
        "[vault]\nenabled = true\npath = \"/var/lib/wrath-e2e-readonly/vault.bin\"\npassphrase = \"${WRATH_VAULT_KEY}\"\n\n[backup]\nenabled = true\nkey_id = \"e2e-backup-key\"\npassphrase = \"${WRATH_BACKUP_PASSPHRASE}\"\n",
    ),
    (
        "helpers",
        r#"[helpers]
enabled = true
adapter_name = "helpers"
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "/helpers/inputs/e2e-guest-mode"
name = "E2E guest mode"

[[helpers.counters]]
path = "/helpers/counters/e2e-door-cycles"
name = "E2E door cycles"
"#,
    ),
    (
        "shelly",
        r#"[shelly]
enabled = true

[[shelly.devices]]
name = "e2e-relay"
family = "switch"
device_base_url = "http://192.168.0.20"
owned_prefix = "/shelly/e2e-relay"
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "media",
        r#"[media]
enabled = true
base_url = "https://media.example.com"
allowed_hosts = ["media.example.com"]
"#,
    ),
    (
        "camera",
        r#"[camera]
enabled = true

[[camera.cameras]]
path = "/cameras/e2e/door"
source_id = "e2e-door"
proxy_base = "http://127.0.0.1:9"
device_service_url = "http://192.168.0.30/onvif/device_service"
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "voice",
        r#"[voice]
enabled = true

[[voice.satellites]]
path = "/voice/satellites/e2e-room"
room = "e2e-room"
wake_word = "wrath"

[voice.stt]
endpoint = "http://127.0.0.1:9"
allowed_cidrs = ["127.0.0.1/32"]

[voice.intent]

[[voice.intent.targets]]
path = "/rooms/e2e-room/lamp"
kind = "switch"
aliases = ["e2e lamp"]
request_schema = "switch@1"
safety = "standard"

[voice.tts]
endpoint = "http://127.0.0.1:9"
allowed_cidrs = ["127.0.0.1/32"]
"#,
    ),
    (
        "zigbee",
        r#"[zigbee]
enabled = true
host = "192.0.2.60"
allowed_cidrs = ["192.168.0.0/16"]

[[zigbee.declared_devices]]
friendly_name = "e2e-lamp"
capabilities = ["switch", "brightness"]
"#,
    ),
    (
        "sonos",
        r#"[sonos]
enabled = true
allowed_cidrs = ["192.168.0.0/16"]

[[sonos.speakers]]
id = "RINCON_0000000000001400"
host = "192.168.0.70"
"#,
    ),
    (
        "tplink",
        r#"[tplink]
enabled = true

[[tplink.devices]]
name = "e2e-plug"
transport = "kasa"
host = "192.168.0.71"
owned_prefix = "/tplink/e2e-plug"
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "wled",
        r#"[wled]
enabled = true

[[wled.devices]]
name = "e2e-strip"
device_base_url = "http://192.168.0.72"
owned_prefix = "/wled/e2e-strip"
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "lifx",
        r#"[lifx]
enabled = true
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "nest",
        r#"[vault]
enabled = true
path = "/var/lib/wrath-e2e-readonly/vault.bin"
passphrase = "${WRATH_VAULT_KEY}"

[nest]
enabled = true
name = "e2e-nest"
owned_prefix = "/nest/e2e"
project_id = "e2e-project"
secret_handle = "secret://e2e-nest"
"#,
    ),
    (
        "sonoff",
        r#"[vault]
enabled = true
path = "/var/lib/wrath-e2e-readonly/vault.bin"
passphrase = "${WRATH_VAULT_KEY}"

[sonoff]
enabled = true

[[sonoff.devices]]
name = "e2e-sonoff"
owned_prefix = "/sonoff/e2e"
host = "192.168.0.95"
device_id = "1000abc"
sealed = true
secret_handle = "secret://e2e-sonoff"
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "meross",
        r#"[vault]
enabled = true
path = "/var/lib/wrath-e2e-readonly/vault.bin"
passphrase = "${WRATH_VAULT_KEY}"

[meross]
enabled = true

[[meross.devices]]
name = "e2e-meross"
owned_prefix = "/meross/e2e"
host = "192.168.0.96"
garage_channels = 1
secret_handle = "secret://e2e-meross"
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "govee",
        r#"[govee]
enabled = true
name = "e2e-govee"
owned_prefix = "/govee/e2e"
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "bambu",
        r#"[vault]
enabled = true
path = "/var/lib/wrath-e2e-readonly/vault.bin"
passphrase = "${WRATH_VAULT_KEY}"

[bambu]
enabled = true

[[bambu.printers]]
name = "e2e-bambu"
owned_prefix = "/bambu/e2e"
host = "192.168.0.97"
serial = "01S00C123456789"
access_code_handle = "secret://e2e-bambu"
tls_insecure = true
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
    (
        "wiz",
        r#"[wiz]
enabled = true
name = "e2e-wiz"
owned_prefix = "/wiz/e2e"
allowed_cidrs = ["192.168.0.0/16"]
lights = [{ id = "porch", target = "192.168.0.99:38899" }]
"#,
    ),
    (
        "hvac",
        r#"[hvac]
enabled = true

[[hvac.controllers]]
name = "e2e-hvac"
owned_prefix = "/hvac/e2e"
kind = "midea"
host = "192.168.0.98"
allowed_cidrs = ["192.168.0.0/16"]
"#,
    ),
];

/// Wraps one section document in a minimal `[daemon]` header carrying the given
/// safety profile.
fn profile_config_toml(section_toml: &str, profile: &str) -> String {
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-readonly-refusal"
bind_addr = "127.0.0.1:0"
data_dir = "/var/lib/wrath-e2e-readonly"
state_db = "/var/lib/wrath-e2e-readonly/state.db"
log_level = "warn"
safety_profile = "{profile}"

{section_toml}
"#
    )
}

#[test]
fn side_by_side_readonly_refuses_every_write_capable_newer_section() {
    for (section, section_toml) in NEW_WRITE_ADAPTER_SECTIONS {
        // Control: the very same document is accepted under `standard`, so the
        // section itself is valid and the profile is the only possible reason
        // for rejection.
        let standard = DaemonConfig::from_toml_str_with_env(
            &profile_config_toml(section_toml, "standard"),
            fixture_env,
        )
        .unwrap_or_else(|err| {
            panic!("[{section}] must be valid under the standard profile, got: {err}")
        });
        assert_eq!(standard.daemon.safety_profile, SafetyProfile::Standard);

        let rejected = DaemonConfig::from_toml_str_with_env(
            &profile_config_toml(section_toml, "side_by_side_readonly"),
            fixture_env,
        );
        let error = match rejected {
            Ok(_) => panic!("side_by_side_readonly must refuse an enabled [{section}] section"),
            Err(error) => error,
        };

        let message = error.to_string();
        assert!(
            message.contains("side_by_side_readonly"),
            "the refusal must name the active safety profile, got: {message}"
        );
        assert!(
            message.contains(&format!("[{section}]")),
            "the refusal must name the offending section [{section}], got: {message}"
        );
    }
}

// ---------------------------------------------------------------------------
// Scenario 13: configuration hygiene for the newer secret-bearing fields
// ---------------------------------------------------------------------------

/// A `[backup]` document whose only variable part is the passphrase reference.
fn backup_hygiene_toml(passphrase: &str) -> String {
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-backup-hygiene"
bind_addr = "127.0.0.1:0"
data_dir = "/var/lib/wrath-e2e-backup"
state_db = "/var/lib/wrath-e2e-backup/state.db"
log_level = "warn"

[vault]
enabled = true
path = "/var/lib/wrath-e2e-backup/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[backup]
enabled = true
key_id = "e2e-backup-key"
passphrase = "{passphrase}"
"#
    )
}

/// A `[camera]` document whose only variable part is the ONVIF password
/// reference. Everything else is valid, so a rejection can only come from the
/// password itself.
fn camera_hygiene_toml(password: &str) -> String {
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-camera-hygiene"
bind_addr = "127.0.0.1:0"
data_dir = "/var/lib/wrath-e2e-camera"
state_db = "/var/lib/wrath-e2e-camera/state.db"
log_level = "warn"

[vault]
enabled = true
path = "/var/lib/wrath-e2e-camera/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[camera]
enabled = true

[[camera.cameras]]
path = "/cameras/e2e/door"
source_id = "e2e-door"
proxy_base = "http://127.0.0.1:9"
device_service_url = "https://192.168.0.30/onvif/device_service"
username = "e2e-camera-user"
password = "{password}"
secret_handle = "secret://adapters/camera/e2e-door"
allowed_cidrs = ["192.168.0.0/16"]
"#
    )
}

#[test]
fn newer_secret_fields_reject_literals_and_require_secret_references() {
    // ---- Literal `backup.passphrase` --------------------------------------
    // Control: the `${ENV_VAR}` form of the same document is accepted.
    DaemonConfig::from_toml_str_with_env(
        &backup_hygiene_toml("${WRATH_BACKUP_PASSPHRASE}"),
        fixture_env,
    )
    .expect("a ${ENV_VAR} backup.passphrase is accepted");

    let literal_backup = DaemonConfig::from_toml_str_with_env(
        &backup_hygiene_toml("literal-archive-passphrase"),
        fixture_env,
    )
    .expect_err("a literal backup.passphrase must never be accepted");
    match literal_backup {
        ConfigError::PlaintextSecretInConfig { field } => {
            assert_eq!(field, "backup.passphrase");
        }
        other => {
            panic!("a literal backup.passphrase must be rejected before deserialization: {other}")
        }
    }

    // ---- Literal `camera.cameras[0].password` -----------------------------
    DaemonConfig::from_toml_str_with_env(
        &camera_hygiene_toml("${WRATH_CAMERA_PASSWORD}"),
        fixture_env,
    )
    .expect("a ${ENV_VAR} camera password is accepted");

    let literal_camera = DaemonConfig::from_toml_str_with_env(
        &camera_hygiene_toml("literal-camera-password"),
        fixture_env,
    )
    .expect_err("a literal camera password must never be accepted");
    match literal_camera {
        ConfigError::PlaintextSecretInConfig { field } => {
            assert_eq!(field, "camera.cameras[0].password");
        }
        other => {
            panic!("a literal camera password must be rejected before deserialization: {other}")
        }
    }

    // ---- Non-`secret://` Vault handles ------------------------------------
    let handle_cases: [(&str, &str, &str); 4] = [
        (
            "media.secret_handle",
            "[media]\nenabled = false\nsecret_handle = \"{handle}\"\n",
            "vault:media-token",
        ),
        (
            "calendar.secret_handle",
            "[calendar]\nenabled = false\nsecret_handle = \"{handle}\"\n",
            "vault:calendar-token",
        ),
        (
            "shelly.devices[0].secret_handle",
            "[shelly]\nenabled = false\n\n[[shelly.devices]]\nname = \"e2e-relay\"\nsecret_handle = \"{handle}\"\n",
            "vault:shelly-token",
        ),
        (
            "camera.cameras[0].secret_handle",
            "[camera]\nenabled = false\n\n[[camera.cameras]]\npath = \"/cameras/e2e/door\"\nsecret_handle = \"{handle}\"\n",
            "vault:camera-token",
        ),
    ];

    for (field, template, raw_handle) in handle_cases {
        let rejected = format!(
            "[daemon]\nbus_id = \"wrath-e2e-handle-hygiene\"\nlog_level = \"warn\"\n\n{}",
            template.replace("{handle}", raw_handle)
        );
        let error = match DaemonConfig::from_toml_str_with_env(&rejected, fixture_env) {
            Ok(_) => panic!("{field} must refuse a raw, non-secret:// handle"),
            Err(error) => error,
        };
        let message = error.to_string();
        assert!(
            message.contains(field),
            "the refusal must name {field}, got: {message}"
        );
        assert!(
            message.contains("secret://"),
            "the refusal must demand a secret:// Vault reference, got: {message}"
        );

        // Control: the same section with a `secret://` reference is accepted.
        let accepted = format!(
            "[daemon]\nbus_id = \"wrath-e2e-handle-hygiene\"\nlog_level = \"warn\"\n\n{}",
            // The Shelly, media and calendar Adapters resolve the handle through the
            // Vault, which only accepts a flat secret name.
            template.replace("{handle}", "secret://e2e_fixture_handle")
        );
        DaemonConfig::from_toml_str_with_env(&accepted, fixture_env)
            .unwrap_or_else(|err| panic!("a secret:// {field} must be accepted, got: {err}"));
    }
}

// ---------------------------------------------------------------------------
// Scenario 14: a Request-grant-only Adapter is refused under side_by_side_readonly
// ---------------------------------------------------------------------------

/// Inert Adapter whose manifest accepts **no** Schema at all yet declares exactly one
/// `BusAction::Request` grant: the "submits Requests but answers none" shape (a voice
/// intent matcher, a helpers group fan-out) that a read-only profile must still
/// refuse. Its `run` only waits for shutdown, so it can never touch the house.
struct RequestGrantOnlyAdapter {
    manifest: AdapterManifest,
}

impl RequestGrantOnlyAdapter {
    fn new() -> Self {
        let who = principal("/adapters/mock-request-only");
        let manifest = AdapterManifest {
            name: "mock-request-only".to_string(),
            version: "0.1.0".to_string(),
            principal: who.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: path("/rooms"),
            is_policy_adapter: false,
            schemas_emitted: Vec::new(),
            schemas_accepted: Vec::new(),
            bus_grants: vec![Grant::new(
                who,
                BusAction::Request,
                GrantTarget::PathGlob(glob("/rooms/**")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )],
            sandbox: vec![SandboxCapability::Egress(EgressRule::None)],
        };
        Self { manifest }
    }
}

#[async_trait]
impl Adapter for RequestGrantOnlyAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        _ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        if *shutdown.borrow() {
            return Ok(());
        }
        while shutdown.changed().await.is_ok() {
            if *shutdown.borrow() {
                return Ok(());
            }
        }
        Ok(())
    }
}

/// Configuration for Scenario 14: a bare `[daemon]` document under the read-only
/// profile, so the safety profile is the only thing that can refuse the Adapter.
fn readonly_request_grant_config_toml(dir: &FsPath) -> String {
    let dir = dir.display();
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-readonly-request-grant"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"
safety_profile = "side_by_side_readonly"
"#
    )
}

#[tokio::test]
async fn readonly_refuses_a_request_grant_only_adapter() {
    // ---- Read-only node: refused before the supervisor ever sees the Adapter.
    let readonly_dir = TempDir::new();
    let readonly = DaemonRuntime::start(
        DaemonConfig::from_toml_str_with_env(
            &readonly_request_grant_config_toml(readonly_dir.path()),
            fixture_env,
        )
        .expect("the read-only daemon document parses and validates"),
    )
    .await
    .expect("the read-only daemon boots");
    assert_eq!(readonly.safety_profile(), SafetyProfile::SideBySideReadonly);

    let refused =
        readonly.start_adapter(Arc::new(RequestGrantOnlyAdapter::new()) as Arc<dyn Adapter>);
    let error = refused.expect_err(
        "an Adapter that accepts no schema but declares a BusAction::Request grant \
         must be refused under side_by_side_readonly",
    );
    let message = error.to_string();
    assert!(
        message.contains("side_by_side_readonly"),
        "the refusal must name the active safety profile, got: {message}"
    );
    assert!(
        readonly
            .adapter_status(&principal("/adapters/mock-request-only"))
            .is_none(),
        "a refused Adapter must never reach the supervisor"
    );

    readonly
        .shutdown()
        .await
        .expect("read-only daemon shutdown");

    // ---- Control: the identical Adapter starts fine under `standard`.
    let standard_dir = TempDir::new();
    let standard = DaemonRuntime::start(load_config(standard_dir.path()))
        .await
        .expect("the standard daemon boots");
    assert_eq!(standard.safety_profile(), SafetyProfile::Standard);
    let started = standard
        .start_adapter(Arc::new(RequestGrantOnlyAdapter::new()) as Arc<dyn Adapter>)
        .expect("the same Adapter must start under the standard profile");
    assert_eq!(started, principal("/adapters/mock-request-only"));
    assert!(
        standard.stop_adapter(&started),
        "the control Adapter must stop again"
    );

    standard.shutdown().await.expect("standard daemon shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 15: a real backup.create.request@1 archives the daemon bundle
// ---------------------------------------------------------------------------

/// Configuration for Scenario 15: the standard fixture document plus an enabled
/// `[backup]` Adapter whose archive directory lives inside the temporary directory.
/// `[config]` stays absent, so the optional `config` bundle entry is simply skipped.
fn backup_create_config_toml(dir: &FsPath) -> String {
    let base = config_toml(dir);
    let dir = dir.display();
    format!(
        r#"{base}
[backup]
enabled = true
archive_dir = "{dir}/backups"
key_id = "{BACKUP_KEY_ID}"
passphrase = "${{WRATH_BACKUP_PASSPHRASE}}"
retention_keep = 2
"#
    )
}

#[tokio::test]
async fn backup_create_request_archives_the_daemon_bundle() {
    let dir = TempDir::new();
    let archive_dir = dir.join("backups");
    let config =
        DaemonConfig::from_toml_str_with_env(&backup_create_config_toml(dir.path()), fixture_env)
            .expect("the backup-enabled configuration parses and validates");

    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon boots with the backup Adapter enabled");
    assert!(
        daemon.enabled_adapters().contains(&"backup"),
        "the backup Adapter must boot, got {:?}",
        daemon.enabled_adapters()
    );

    // Checkpoint the WAL so `state.db` and its sidecars hold still while the archive
    // reads them: the Adapter fails closed on a database that changes underneath it.
    daemon.sync_state().expect("checkpoint durable state");

    // `backup.create.request@1` is `SafetyClass::Standard`, so a plain root Request
    // over the bus is enough — no approval and no pinning, unlike the `Critical`
    // `backup.restore.request@1` (see `crates/wrath-adapter-backup/tests/backup_e2e.rs`).
    // Only the opaque `key_id` travels on the bus; the passphrase never does.
    //
    // `wrath_adapter_backup::BackupCreateRequest` is the Adapter's on-bus payload and is
    // a different type from the daemon's own `BackupCreateRequest` backup helper imported
    // at the top of this file, so it is named explicitly here.
    let request_payload = serde_json::to_value(wrath_adapter_backup::BackupCreateRequest {
        key_id: BACKUP_KEY_ID.to_string(),
        label: None,
        include_recorder: None,
        retention_keep: None,
    })
    .expect("the backup create request payload serializes");

    // The create reads a live SQLite database, which the Adapter refuses to archive if
    // it changes during the read. Retry a bounded number of times rather than racing the
    // daemon's own background readers; a genuine failure still fails the assertions below.
    let client = reqwest::Client::new();
    let mut body = post_bus_request(
        &client,
        daemon.http_addr(),
        daemon.root_token(),
        BACKUP_THING_PATH,
        &backup_create_request_name(),
        request_payload.clone(),
        20_000,
    )
    .await;
    for _ in 0..2 {
        if outcome_kind(&body) == "response" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        body = post_bus_request(
            &client,
            daemon.http_addr(),
            daemon.root_token(),
            BACKUP_THING_PATH,
            &backup_create_request_name(),
            request_payload.clone(),
            20_000,
        )
        .await;
    }
    assert_eq!(
        outcome_kind(&body),
        "response",
        "the backup Adapter must answer the create request, got: {body}"
    );

    let response = outcome_payload(&body);
    assert_eq!(
        response["ok"],
        json!(true),
        "the create response must report success, got: {response}"
    );

    let archive_name = response["archive"]
        .as_str()
        .expect("the create response names the archive it wrote");
    let archive_path = archive_dir.join(archive_name);
    assert!(
        archive_path.is_file(),
        "the archive must exist inside backup.archive_dir, expected {archive_path:?}"
    );

    let included = response["included"]
        .as_array()
        .expect("the create response lists the included entries");
    for mandatory in ["state.db", "vault.bin"] {
        assert!(
            included
                .iter()
                .any(|entry| entry.as_str() == Some(mandatory)),
            "the archive must include '{mandatory}', got {included:?}"
        );
    }

    daemon.shutdown().await.expect("clean shutdown");
}

// ---------------------------------------------------------------------------
// Scenario 16: [backup] fails closed on a layout it cannot archive
// ---------------------------------------------------------------------------

/// Configuration for Scenario 16: a `[backup]`-enabled document whose only variable
/// part is the `[vault]` section. The layout rule the backup Adapter actually needs is
/// `<data_dir>/state.db` plus `<data_dir>/vault.bin`, because it collects a fixed set of
/// names under its source root and refuses to write an archive without `state.db` and
/// `vault.bin`.
fn backup_layout_toml(vault_toml: &str) -> String {
    format!(
        r#"
[daemon]
bus_id = "wrath-e2e-backup-layout"
bind_addr = "127.0.0.1:0"
data_dir = "/var/lib/wrath-e2e-backup-layout"
state_db = "/var/lib/wrath-e2e-backup-layout/state.db"
log_level = "warn"

{vault_toml}

[backup]
enabled = true
key_id = "{BACKUP_KEY_ID}"
passphrase = "${{WRATH_BACKUP_PASSPHRASE}}"
retention_keep = 2
"#
    )
}

#[test]
fn backup_refuses_a_layout_it_cannot_archive() {
    let accepted_vault = r#"[vault]
enabled = true
path = "/var/lib/wrath-e2e-backup-layout/vault.bin"
passphrase = "${WRATH_VAULT_KEY}"
"#;
    let disabled_vault = r#"[vault]
enabled = false
path = "/var/lib/wrath-e2e-backup-layout/vault.bin"
passphrase = "${WRATH_VAULT_KEY}"
"#;
    let misplaced_vault = r#"[vault]
enabled = true
path = "/var/lib/wrath-e2e-backup-layout/elsewhere/vault.bin"
passphrase = "${WRATH_VAULT_KEY}"
"#;

    // Control: the layout rule is satisfied, so the document is accepted.
    let accepted =
        DaemonConfig::from_toml_str_with_env(&backup_layout_toml(accepted_vault), fixture_env)
            .expect("a [backup] document with <data_dir>/vault.bin must be accepted");
    assert!(accepted
        .backup
        .as_ref()
        .is_some_and(|section| section.enabled));

    // A disabled Vault means an archive could never contain `vault.bin`.
    let disabled =
        DaemonConfig::from_toml_str_with_env(&backup_layout_toml(disabled_vault), fixture_env)
            .expect_err("a disabled [vault] must be refused when [backup] is enabled");
    let disabled_message = disabled.to_string();
    assert!(
        disabled_message.contains("vault"),
        "the refusal must name the Vault as the reason, got: {disabled_message}"
    );

    // A Vault anywhere but <data_dir>/vault.bin is not where the Adapter looks.
    let misplaced =
        DaemonConfig::from_toml_str_with_env(&backup_layout_toml(misplaced_vault), fixture_env)
            .expect_err("a vault.path outside <data_dir>/vault.bin must be refused");
    let misplaced_message = misplaced.to_string();
    assert!(
        misplaced_message.contains("vault"),
        "the refusal must name the Vault path as the reason, got: {misplaced_message}"
    );
}

// ---------------------------------------------------------------------------
// The hub serves the web app and its product routes from one listener
// ---------------------------------------------------------------------------

/// With `[daemon] ui_dir` pointing at a built web app, the hub serves its `index.html` at
/// `/` and for app routes, lists its own `integration.status@1` Facts on
/// `/v1/integrations`, and counts them on `/v1/health`.
#[tokio::test]
async fn hub_serves_the_web_app_and_reports_its_integrations() {
    let dir = TempDir::new();
    let ui_dir = dir.path().join("ui");
    std::fs::create_dir_all(&ui_dir).expect("web app folder");
    let index = "<!doctype html><title>Wrath web app fixture</title>";
    std::fs::write(ui_dir.join("index.html"), index).expect("index.html");
    std::fs::write(ui_dir.join("app.js"), "console.log('fixture');").expect("app.js");

    let base = config_toml(dir.path()).replacen(
        "log_level = \"warn\"\n",
        &format!("log_level = \"warn\"\nui_dir = \"{}\"\n", ui_dir.display()),
        1,
    );
    let raw = format!(
        "{base}\n[hue]\nenabled = true\nbase_url = \"https://192.0.2.11\"\napplication_key = \"${{WRATH_HUE_APP_KEY}}\"\npinned_ca_pem_path = \"{}/missing-ca.pem\"\n",
        dir.path().display()
    );
    let config =
        DaemonConfig::from_toml_str_with_env(&raw, fixture_env).expect("configuration is valid");
    assert_eq!(config.daemon.ui_dir.as_deref(), Some(ui_dir.as_path()));
    let daemon = DaemonRuntime::start(config).await.expect("hub starts");
    let addr = daemon.http_addr();
    let client = reqwest::Client::new();
    wait_for_health(&client, addr).await;

    // The web app, with no access token: `/`, an app route and a static asset.
    for route in ["/", "/settings/integrations"] {
        let response = client
            .get(http_url(addr, route))
            .send()
            .await
            .expect("GET web app");
        assert_eq!(response.status(), 200, "{route}");
        assert_eq!(response.text().await.expect("body"), index, "{route}");
    }
    let script = client
        .get(http_url(addr, "/app.js"))
        .send()
        .await
        .expect("GET asset");
    assert_eq!(script.status(), 200);
    assert_eq!(
        script.text().await.expect("body"),
        "console.log('fixture');"
    );

    // Wait until every integration has settled: Hue keeps retrying (its certificate is
    // missing) and every other one is running.
    let ids: Vec<String> = daemon.integrations().keys().cloned().collect();
    assert!(ids.iter().any(|id| id == "hue"));
    assert!(ids.len() > 1, "more than Hue is configured: {ids:?}");
    let statuses = daemon.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(glob("/system/integrations/**")),
            SchemaPattern::Exact(schema("integration.status@1")),
        )
        .with_retained(true),
        DeliveryClass::Latest { capacity: 64 },
    ));
    let mut latest: std::collections::BTreeMap<String, Value> = Default::default();
    let settled = |latest: &std::collections::BTreeMap<String, Value>| {
        ids.iter().all(|id| {
            let want = if id == "hue" { "retrying" } else { "running" };
            latest.get(id).is_some_and(|p| p["state"] == want)
        })
    };
    while !settled(&latest) {
        let event = recv_event(&statuses, Duration::from_secs(10))
            .await
            .expect("integration status Facts are published");
        let id = event.payload["id"].as_str().unwrap_or_default().to_string();
        latest.insert(id, event.payload);
    }

    // `/v1/integrations` lists exactly the hub's own status Facts.
    let listed: Value = client
        .get(http_url(addr, "/v1/integrations"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/integrations")
        .json()
        .await
        .expect("integrations JSON");
    let listed = listed["integrations"]
        .as_array()
        .expect("integrations array");
    let mut listed_ids: Vec<String> = listed
        .iter()
        .map(|i| i["id"].as_str().expect("id").to_string())
        .collect();
    listed_ids.sort();
    let mut expected_ids = ids.clone();
    expected_ids.sort();
    assert_eq!(listed_ids, expected_ids);
    for item in listed {
        let id = item["id"].as_str().expect("id");
        assert_eq!(item["name"], latest[id]["name"], "{id}");
        assert_eq!(item["state"], latest[id]["state"], "{id}");
    }
    let hue = listed
        .iter()
        .find(|i| i["id"] == "hue")
        .expect("hue listed");
    assert_eq!(hue["name"], "Philips Hue");
    assert!(hue["message"].is_string());

    // `/v1/health` counts them (it needs no token).
    let health: Value = client
        .get(http_url(addr, "/v1/health"))
        .send()
        .await
        .expect("GET /v1/health")
        .json()
        .await
        .expect("health JSON");
    assert_eq!(health["status"], "degraded");
    assert_eq!(health["integrations"]["running"], json!(ids.len() - 1));
    assert_eq!(health["integrations"]["failed"], json!(1));

    // Approvals are readable through the hub (none are pending).
    let approvals = client
        .get(http_url(addr, "/v1/approvals"))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/approvals");
    assert_eq!(approvals.status(), 200);
    let approvals: Value = approvals.json().await.expect("approvals JSON");
    assert_eq!(approvals["approvals"], json!([]));

    // A wrong access token gets the plain error envelope.
    let refused = client
        .get(http_url(addr, "/v1/devices"))
        .bearer_auth("wrath_p_not-a-real-token")
        .send()
        .await
        .expect("GET /v1/devices");
    assert_eq!(refused.status(), 401);
    let refused: Value = refused.json().await.expect("error JSON");
    assert_eq!(refused["error"]["code"], "invalid_token");

    daemon.shutdown().await.expect("clean shutdown");
}
