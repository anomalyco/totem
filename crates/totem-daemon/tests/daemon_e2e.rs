//! End-to-end tests for the `totemd` daemon.
//!
//! Five scenarios are exercised against the real runtime, SQLite state store,
//! Vault, Recorder, Clock, Sun, Flow engine, HTTP API and encrypted backup:
//!
//! 1. `${ENV_VAR}` expansion and refusal of literal secrets in `totem.toml`.
//! 2. Boot with several Adapters, a Sun-driven Flow and Recorder persistence.
//! 3. Restart over the same `state.db`, keeping Thing identity, Grants, Flows
//!    and household principals (with their bearer tokens) usable.
//! 4. Encrypted backup/restore round trip covering every bundled artefact.
//! 5. Multi-user household authorisation: Guest denied Critical, allowed
//!    Standard; Admin allowed Critical; revocation invalidates the token.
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
use totem_adapter_flow::{EmitAction, FlowSpec, TransformSpec, TriggerRoute};
use totem_adapter_homekit::{FilePairingStore, PairingStore};
use totem_adapter_recorder::RecorderQueryRequest;
use totem_adapter_state::{PersistedThingMount, PrincipalRole, StateStorage, StateStore};
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};
use totem_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, PrincipalKind, Route, RouteFilter, SafetyClass, SandboxCapability, Schema,
    SchemaName, SchemaPattern, SubscriberClass, Subscription, ThingId,
};
use totem_daemon::backup::{
    create_encrypted_backup, restore_encrypted_backup, BackupCreateRequest, BackupKdfParams,
    BackupRestoreTargets, BACKUP_ARCHIVE_VERSION,
};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

/// Root bearer credential used by every fixture configuration.
const ROOT_TOKEN: &str = "totem_e2e_root_token_0123456789abcdef";
/// Vault master passphrase used by every fixture configuration.
const VAULT_PASSPHRASE: &str = "totem-e2e-vault-passphrase";
/// Backup archive passphrase (must be at least `MIN_BACKUP_PASSPHRASE_LEN`).
const BACKUP_PASSPHRASE: &[u8] = b"totem-e2e-backup-passphrase";
/// Valid HAP setup code used by the HomeKit pairing store fixture.
const SETUP_CODE: &str = "123-45-678";
/// 32-byte Insteon modem key sealed in the Vault fixture.
const RADIO_KEY: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];

// ---------------------------------------------------------------------------
// Fixtures and helpers
// ---------------------------------------------------------------------------

/// Temporary directory removed on drop, even when an assertion panics.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-e2e-{}", Uuid::now_v7()));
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
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "TOTEM_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        "TOTEM_HA_TOKEN" => Some("fixture-ha-token".to_string()),
        "TOTEM_HUE_APP_KEY" => Some("fixture-hue-application-key".to_string()),
        "TOTEM_MQTT_USERNAME" => Some("totem".to_string()),
        "TOTEM_MQTT_PASSWORD" => Some("fixture-mqtt-password".to_string()),
        "TOTEM_HOMEKIT_SETUP_CODE" => Some(SETUP_CODE.to_string()),
        "TOTEM_FEDERATION_TOKEN" => Some("fixture-federation-token".to_string()),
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
bus_id = "totem-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{TOTEM_VAULT_KEY}}"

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
    grant_everything(bus, who);
    bus.subscribe(Route::observer(
        who.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(glob("/**")),
            SchemaPattern::Exact(name.clone()),
        ),
        DeliveryClass::Latest { capacity: 64 },
    ))
}

async fn recv_event(sub: &Subscription, wait: Duration) -> Option<Event> {
    match tokio::time::timeout(wait, sub.recv()).await {
        Ok(Some(delivery)) => Some(delivery.event),
        _ => None,
    }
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
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::PathGlob(glob("/astronomy/**")),
            SchemaPattern::Exact(schema("sun@1")),
        )),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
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
        enabled: true,
        trigger_route: TriggerRoute::new(RouteFilter::new(
            GrantTarget::ExactPath(path("/adapters/clock/e2e")),
            SchemaPattern::Exact(schema("clock.tick@1")),
        )),
        filter_predicates: Vec::new(),
        transform: TransformSpec::Identity,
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

// ---------------------------------------------------------------------------
// Scenario 1: configuration parsing
// ---------------------------------------------------------------------------

#[test]
fn config_env_expansion_and_plaintext_secret_rejection() {
    let raw = config_toml(FsPath::new("/var/lib/totem"));

    // `${TOTEM_ROOT_TOKEN}` and `${TOTEM_VAULT_KEY}` expand to the looked-up values.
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
        "an unset TOTEM_ROOT_TOKEN must fail closed, never boot with a placeholder"
    );

    // A literal secret in totem.toml is rejected outright.
    let literal_root = raw.replace(
        "${TOTEM_ROOT_TOKEN}",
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

    let literal_vault = raw.replace("${TOTEM_VAULT_KEY}", "another-hardcoded-secret");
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

#[test]
fn example_configuration_parses_and_validates() {
    let raw = include_str!("../../../totem.example.toml");
    let config = DaemonConfig::from_toml_str_with_env(raw, fixture_env)
        .expect("totem.example.toml must stay a valid, secret-free configuration");
    assert_eq!(config.daemon.bus_id, "home");
    assert_eq!(config.daemon.bind_addr.port(), 8080);
    assert!(config.vault.as_ref().is_some_and(|vault| vault.enabled));
    assert!(config
        .recorder
        .as_ref()
        .is_some_and(|section| section.enabled));
    assert!(config
        .clock
        .as_ref()
        .is_some_and(|section| !section.schedules.is_empty()));
    assert!(config
        .federation
        .as_ref()
        .is_some_and(|section| section.hub.is_some() && section.edge.is_some()));
    let aladdin = config.aladdin.as_ref().expect("Aladdin section is present");
    assert!(aladdin.secret_handle.starts_with("secret://"));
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

    let config_path = dir.join("totem.toml");
    let state_db_path = dir.join("state.db");
    let vault_path = dir.join("vault.bin");
    let pairing_path = dir.join("homekit-pairings.json");
    let extra_key_name = "signing.key";
    let extra_key_path = dir.join(extra_key_name);
    let archive_path = dir.join("backup.totembk");

    let config_text = config_toml(dir.path());
    std::fs::write(&config_path, &config_text).expect("write totem.toml");

    let lamp_path = path("/rooms/office/lamp");
    let lamp_schema = schema("lamp.power@1");
    let household = principal("/principals/household");
    let flow = restart_flow(&lamp_schema);
    let radio_key_owner = principal("/adapters/insteon");
    let radio_key_name = "insteon-modem-key";
    let extra_key_bytes = b"totem-e2e-extra-signing-key-material".to_vec();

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
        config_path: Some(restore_dir.join("totem.toml")),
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
    let tampered_tag_path = dir.join("tampered-tag.totembk");
    std::fs::write(&tampered_tag_path, &tampered_tag).expect("write tampered tag archive");
    assert!(
        restore_encrypted_backup(&tampered_tag_path, BACKUP_PASSPHRASE, &targets).is_err(),
        "a one-byte ciphertext/tag tamper must fail AEAD verification"
    );

    // Flip one byte in the authenticated header: must also fail closed.
    let mut tampered_header = original_bytes.clone();
    tampered_header[8] ^= 0x40;
    let tampered_header_path = dir.join("tampered-header.totembk");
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
            .expect("read restored totem.toml");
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
        !contains_bytes(&db_bytes, b"totem_p_"),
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

    // Revoking the Guest ONLY in durable StateStore (simulating `totemd principal revoke`)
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
