//! End-to-end tests for daemon wiring of native protocols and proxy helpers:
//!
//! 1. `wrathd check` validates `[[helpers.proxies]]` (valid switch/sensor proxies with fallback
//!    and linear transforms pass; cycles and incompatible transforms such as Invert on
//!    temperature are rejected).
//! 2. `wrathd check` rejects `[matter] mode = "native"` when `vault.enabled = false` with a
//!    clear plain sentence, accepts it when `vault.enabled = true`, and keeps default sidecar
//!    mode working unchanged.
//! 3. `wrathd check` validates `[mqtt]` TLS and Z2M dedup options.
//! 4. Real daemon startup with `[[helpers.proxies]]` mirrors state from a helper switch and
//!    forwards switch requests cleanly.
//! 5. HomeKit bridge starts cleanly with `VaultPairingStore` when `vault.enabled = true`, seals
//!    its pairings in the vault without creating a plaintext file, and migrates an existing
//!    `0600` pairing file atomically into the vault.
//! 6. HomeKit controller seals its pairing identity in the vault when `vault.enabled = true`
//!    using stable, order-independent vault slot names derived from `owned_prefix`.
//! 7. HomeKit pairing endpoints (`GET /v1/integrations/homekit/pairing`, `wrathd homekit`,
//!    and `DELETE /v1/integrations/homekit`) use the vault when enabled, never create a
//!    plaintext pairing file, and survive restarts without `MigrationConflict`.
//! 8. Native Matter mode starts cleanly with `vault.enabled = true` and seals its fabric keys
//!    in the vault as `SecretKind::RadioKey`.
//! 9. Real daemon Hue wiring persists `hue-paths.json`; "Gästrum" appears verbatim in `GET /v1/rooms` across restart.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::process::Command as AsyncCommand;
use wrath_adapter_homekit::{
    FilePairingStore, PairingStore, BRIDGE_PAIRINGS_SECRET_NAME, CONTROLLER_PAIRINGS_SECRET_NAME,
    HOMEKIT_RADIO_PROTOCOL,
};
use wrath_adapter_matter::native::{
    FABRIC_HUB_NOC_CERT_SECRET, FABRIC_HUB_NOC_KEY_SECRET, FABRIC_IPK_EPOCH_KEY_SECRET,
    FABRIC_ROOT_CERT_SECRET, FABRIC_ROOT_KEY_SECRET, MATTER_RADIO_PROTOCOL,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{atomic::{AtomicBool, Ordering}, Arc};
use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use tokio::net::TcpListener;
use wrath_adapter_hue::HUE_APP_KEY_HEADER;

use chrono::DateTime;
use wrath_adapter_discovery::{
    DiscoveryFoundPayload, DiscoveryLostPayload, DiscoveryTransport, LostReason,
};
use wrath_adapter_esphome::ApiEncryption;
use wrath_adapter_vault::SecretKind;
use wrath_core::{
    DeliveryClass, Event, GrantTarget, Origin, Path, PrincipalId, Route, RouteFilter,
    SchemaName, SchemaPattern, SubscriberClass,
};
use wrath_daemon::config::{DaemonConfig, MatterMode, ZigbeeMode};
use wrath_daemon::homekit_setup::controller_pairing_slot_name;
use wrath_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "wrath_e2e_root_token_native_proto_0123456789";
const VAULT_PASSPHRASE: &str = "wrath-e2e-native-protocols-vault-pass";
const HOMEKIT_SETUP_CODE: &str = "314-15-926";
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);
const HUE_APP_KEY: &str = "wrath-e2e-hue-application-key-1234";

struct TempHome {
    dir: PathBuf,
}

impl TempHome {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wrath-native-wire-{tag}-{}", std::process::id()));
        std::fs::create_dir(&dir).expect("create temp dir");
        Self { dir }
    }

    fn path(&self) -> &FsPath {
        &self.dir
    }

    fn write_config(&self, vault: bool, body: &str) -> PathBuf {
        let path = self.dir.join("wrath.toml");
        let data_dir = self.dir.join("data");
        let vault_block = if vault {
            format!(
                "[vault]\nenabled = true\npath = \"{}/vault.bin\"\npassphrase = \"${{WRATH_VAULT_KEY}}\"\n",
                data_dir.display()
            )
        } else {
            "[vault]\nenabled = false\n".to_string()
        };
        std::fs::write(
            &path,
            format!(
                "[daemon]\nbus_id = \"native-wire\"\ndata_dir = \"{}\"\nstate_db = \"{}/state.db\"\n\n{vault_block}\n{body}",
                data_dir.display(),
                data_dir.display()
            ),
        )
        .expect("write wrath.toml");
        path
    }

    async fn run_check(&self, config: &FsPath) -> (Option<i32>, String) {
        let child = AsyncCommand::new(env!("CARGO_BIN_EXE_wrathd"))
            .arg("--config")
            .arg(config)
            .arg("check")
            .env("HOME", &self.dir)
            .env("WRATH_VAULT_KEY", VAULT_PASSPHRASE)
            .env("WRATH_ROOT_TOKEN", ROOT_TOKEN)
            .env_remove("WRATH_CONFIG")
            .current_dir(&self.dir)
            .kill_on_drop(true)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn wrathd check");

        let output = tokio::time::timeout(CHECK_TIMEOUT, child.wait_with_output())
            .await
            .expect("wrathd check finished within timeout")
            .expect("read wrathd check output");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (output.status.code(), combined)
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn test_env(name: &str) -> Option<String> {
    match name {
        "WRATH_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "WRATH_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        "WRATH_HOMEKIT_CODE" => Some(HOMEKIT_SETUP_CODE.to_string()),
        "WRATH_HUE_KEY" => Some(HUE_APP_KEY.to_string()),
        _ => None,
    }
}

fn parse_runtime_config(dir: &FsPath, vault: bool, extra: &str) -> DaemonConfig {
    let d = dir.display();
    let vault_section = if vault {
        format!(
            "[vault]\nenabled = true\npath = \"{d}/vault.bin\"\npassphrase = \"${{WRATH_VAULT_KEY}}\"\n"
        )
    } else {
        "[vault]\nenabled = false\n".to_string()
    };
    let toml = format!(
        r#"
[daemon]
bus_id = "native-wire-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{d}"
state_db = "{d}/state.db"
root_token = "${{WRATH_ROOT_TOKEN}}"
log_level = "warn"

{vault_section}
{extra}
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, test_env).expect("parse daemon config")
}

async fn wait_for_retained(
    daemon: &RunningDaemon,
    path: &str,
    schema: &str,
    expected: &Value,
) -> Value {
    let events = daemon.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::ExactPath(Path::new(path).unwrap()),
            SchemaPattern::Exact(SchemaName::parse(schema).unwrap()),
        ),
        DeliveryClass::Latest { capacity: 8 },
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(delivery) = events.recv().await {
            if &delivery.event.payload == expected {
                return delivery.event.payload;
            }
        }
        panic!("closed while waiting for {path} ({schema})")
    }).await.unwrap_or_else(|_| panic!("missing {path} ({schema}) = {expected}"))
}

async fn send_request(
    client: &reqwest::Client,
    addr: SocketAddr,
    path: &str,
    schema: &str,
    payload: Value,
) -> Value {
    let response = client
        .post(format!("http://{addr}/v1/requests"))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({
            "path": path,
            "schema": schema,
            "payload": payload,
            "deadline_ms": 5_000,
        }))
        .send()
        .await
        .expect("POST /v1/requests");
    assert_eq!(response.status(), 200, "request to {path} ({schema}) failed");
    let body: Value = response.json().await.expect("JSON response");
    assert_eq!(
        body.pointer("/outcome/kind/type").and_then(Value::as_str),
        Some("response"),
        "{schema} at {path}: {body}"
    );
    body.pointer("/outcome/payload").cloned().unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrathd_check_validates_helpers_proxies() {
    let home = TempHome::new("proxies");

    // 1. Valid switch proxy + calibrated sensor proxy with fallback and Linear transform.
    let valid_cfg = home.write_config(
        false,
        r#"
[helpers]
enabled = true

[[helpers.input_booleans]]
path = "/helpers/porch-real"
name = "Porch real"
initial = false

[[helpers.proxies]]
path = "/helpers/porch-proxy"
name = "Porch proxy"
target = "/helpers/porch-real"
traits = ["switch@1"]

[[helpers.proxies]]
path = "/helpers/living-temp"
name = "Living room calibrated temperature"
target = "/sensors/living-raw"
fallback = "/sensors/living-backup"
traits = ["temperature@1"]
read_only = true

[helpers.proxies.transform]
kind = "linear"
scale = 1.0
offset = -0.5
"#,
    );
    let (code, output) = home.run_check(&valid_cfg).await;
    assert_eq!(code, Some(0), "valid proxies should pass check:\n{output}");

    // 2. Proxy cycle (A -> B -> A) must be rejected.
    let cycle_cfg = home.write_config(
        false,
        r#"
[helpers]
enabled = true

[[helpers.proxies]]
path = "/helpers/proxy-a"
target = "/helpers/proxy-b"
traits = ["switch@1"]

[[helpers.proxies]]
path = "/helpers/proxy-b"
target = "/helpers/proxy-a"
traits = ["switch@1"]
"#,
    );
    let (code, output) = home.run_check(&cycle_cfg).await;
    assert_eq!(code, Some(2), "proxy cycle should fail check:\n{output}");

    // 2b. Cross-helper cycle (proxy -> group -> proxy) must also be rejected.
    let cross_cycle_cfg = home.write_config(
        false,
        r#"
[helpers]
enabled = true

[[helpers.groups]]
path = "/helpers/group-a"
name = "Group A"
kind = "switch"
members = [{ path = "/helpers/proxy-g", state_schema = "switch@1" }]

[[helpers.proxies]]
path = "/helpers/proxy-g"
target = "/helpers/group-a"
traits = ["switch@1"]
"#,
    );
    let (code, output) = home.run_check(&cross_cycle_cfg).await;
    assert_eq!(
        code,
        Some(2),
        "proxy-group cycle should fail check:\n{output}"
    );

    // 3. Invert transform on temperature@1 must be rejected.
    let bad_transform_cfg = home.write_config(
        false,
        r#"
[helpers]
enabled = true

[[helpers.proxies]]
path = "/helpers/bad-temp"
target = "/sensors/raw-temp"
traits = ["temperature@1"]

[helpers.proxies.transform]
kind = "invert"
"#,
    );
    let (code, output) = home.run_check(&bad_transform_cfg).await;
    assert_eq!(
        code,
        Some(2),
        "Invert on temperature@1 should fail check:\n{output}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrathd_check_validates_native_matter_vault_requirement() {
    let home = TempHome::new("matter");

    // 1. Native Matter without vault fails check with a plain sentence.
    let no_vault = home.write_config(
        false,
        r#"
[matter]
enabled = true
mode = "native"
"#,
    );
    let (code, output) = home.run_check(&no_vault).await;
    assert_eq!(code, Some(2), "native Matter without vault must fail:\n{output}");
    assert!(
        output.contains("the vault is turned off"),
        "expected plain sentence about vault being off:\n{output}"
    );
    assert!(
        output.contains("Fix: set enabled = true under [vault]"),
        "expected plain fix line:\n{output}"
    );

    // 2. Native Matter with vault enabled passes check.
    let with_vault = home.write_config(
        true,
        r#"
[matter]
enabled = true
mode = "native"
"#,
    );
    let (code, output) = home.run_check(&with_vault).await;
    assert_eq!(
        code,
        Some(0),
        "native Matter with vault enabled must pass:\n{output}"
    );

    // 3. Default sidecar mode continues working with vault disabled.
    let sidecar = home.write_config(
        false,
        r#"
[matter]
enabled = true
ws_url = "ws://127.0.0.1:5580/ws"
"#,
    );
    let (code, output) = home.run_check(&sidecar).await;
    assert_eq!(
        code,
        Some(0),
        "sidecar Matter with vault disabled must pass:\n{output}"
    );

    let parsed = DaemonConfig::from_toml_str_with_env(
        "[daemon]\ndata_dir = \"/tmp/t\"\n[matter]\nenabled = true\nws_url = \"ws://127.0.0.1:5580/ws\"\n",
        test_env,
    )
    .expect("sidecar config parses");
    assert_eq!(parsed.matter.expect("matter").mode, MatterMode::Sidecar);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrathd_check_validates_mqtt_tls_and_z2m_dedup() {
    let home = TempHome::new("mqtt");
    let ca_path = home.path().join("ca.pem");
    std::fs::write(&ca_path, "-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----\n")
        .expect("write placeholder ca");

    // 1. Valid TLS + CA path + explicit skip_z2m_bridge_devices.
    let valid = home.write_config(
        false,
        &format!(
            r#"
[mqtt]
enabled = true
host = "192.168.1.20"
port = 8883
tls = true
ca_pem_path = "{}"
skip_z2m_bridge_devices = true
allowed_cidrs = ["192.168.1.20/32"]
"#,
            ca_path.display()
        ),
    );
    let (code, output) = home.run_check(&valid).await;
    assert_eq!(code, Some(0), "valid mqtt TLS config should pass:\n{output}");

    // 2. ca_pem_path set with tls = false must be rejected.
    let bad = home.write_config(
        false,
        &format!(
            r#"
[mqtt]
enabled = true
host = "192.168.1.20"
tls = false
ca_pem_path = "{}"
allowed_cidrs = ["192.168.1.20/32"]
"#,
            ca_path.display()
        ),
    );
    let (code, output) = home.run_check(&bad).await;
    assert_eq!(
        code,
        Some(2),
        "mqtt ca_pem_path without tls = true must fail check:\n{output}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_helpers_proxy_mirrors_state_and_forwards_requests() {
    let home = TempHome::new("proxy-run");
    let config = parse_runtime_config(
        home.path(),
        false,
        r#"
[helpers]
enabled = true
owned_prefix = "/helpers"

[[helpers.input_booleans]]
path = "/helpers/lamp-real"
name = "Lamp real"
initial = false

[[helpers.proxies]]
path = "/helpers/lamp-proxy"
name = "Lamp proxy"
target = "/helpers/lamp-real"
traits = ["switch@1"]
"#,
    );

    let daemon = DaemonRuntime::start(config).await.expect("daemon starts");
    let client = reqwest::Client::new();

    // Proxy mirrors initial state from target helper switch.
    wait_for_retained(&daemon, "/helpers/lamp-real", "switch@1", &json!({ "on": false })).await;
    wait_for_retained(&daemon, "/helpers/lamp-proxy", "switch@1", &json!({ "on": false })).await;

    // Request sent to the proxy forwards to the real helper switch and updates both.
    let reply = send_request(
        &client,
        daemon.http_addr(),
        "/helpers/lamp-proxy",
        "switch@1",
        json!({ "on": true }),
    )
    .await;
    assert_eq!(reply["on"], json!(true), "proxy reply: {reply}");

    wait_for_retained(&daemon, "/helpers/lamp-real", "switch@1", &json!({ "on": true })).await;
    wait_for_retained(&daemon, "/helpers/lamp-proxy", "switch@1", &json!({ "on": true })).await;

    daemon.shutdown().await.expect("daemon stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_homekit_bridge_uses_vault_pairing_store_and_migrates_file() {
    // Part A: fresh start with vault enabled seals bridge pairings in vault, no plaintext file.
    let home = TempHome::new("hk-vault");
    let config = parse_runtime_config(
        home.path(),
        true,
        r#"
[homekit]
enabled = true
bind_addr = "127.0.0.1:0"
setup_code = "${WRATH_HOMEKIT_CODE}"
advertise_mdns = false
"#,
    );
    let daemon = DaemonRuntime::start(config).await.expect("daemon starts");
    let vault = daemon.vault_store().expect("vault enabled");
    let owner = PrincipalId::new("/adapters/homekit").expect("principal");

    let entry = vault
        .get(&owner, BRIDGE_PAIRINGS_SECRET_NAME)
        .expect("vault read")
        .expect("bridge pairings sealed in vault");
    assert_eq!(
        entry.metadata.kind,
        SecretKind::RadioKey {
            protocol: HOMEKIT_RADIO_PROTOCOL.to_string(),
        }
    );
    assert!(
        !home.path().join("homekit-pairings.json").exists(),
        "plaintext pairing file must not be created when vault is enabled"
    );
    daemon.shutdown().await.expect("daemon stops");

    // Part B: existing 0600 pairing file is migrated atomically into the vault and removed.
    let mig_home = TempHome::new("hk-migrate");
    let legacy_file = mig_home.path().join("homekit-pairings.json");
    let legacy_store = FilePairingStore::load_or_create(&legacy_file, None, HOMEKIT_SETUP_CODE)
        .expect("create legacy pairing file");
    let expected_pairing_id = legacy_store.bridge_identity().pairing_id;
    drop(legacy_store);
    assert!(legacy_file.exists(), "legacy pairing file exists before migration");

    let mig_config = parse_runtime_config(
        mig_home.path(),
        true,
        r#"
[homekit]
enabled = true
bind_addr = "127.0.0.1:0"
setup_code = "${WRATH_HOMEKIT_CODE}"
advertise_mdns = false
"#,
    );
    let daemon = DaemonRuntime::start(mig_config).await.expect("daemon starts");
    let vault = daemon.vault_store().expect("vault enabled");
    let migrated = vault
        .get(&owner, BRIDGE_PAIRINGS_SECRET_NAME)
        .expect("vault read")
        .expect("migrated bridge pairings in vault");
    let sealed_json: Value =
        serde_json::from_slice(migrated.value.as_bytes()).expect("valid pairing JSON");
    assert_eq!(
        sealed_json["pairing_id"].as_str(),
        Some(expected_pairing_id.as_str()),
        "migrated vault entry must preserve exact bridge identity"
    );
    assert!(
        !legacy_file.exists(),
        "legacy plaintext pairing file should be deleted after verified migration"
    );
    daemon.shutdown().await.expect("daemon stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_homekit_controller_seals_pairings_in_vault() {
    let home = TempHome::new("hkctrl-vault");
    // Bind a local listener so target is a valid local socket address.
    let dummy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dummy port");
    let target = dummy.local_addr().expect("dummy addr");
    drop(dummy);

    let config = parse_runtime_config(
        home.path(),
        true,
        &format!(
            r#"
[homekit_controller]
enabled = true
target = "{target}"
"#
        ),
    );
    let daemon = DaemonRuntime::start(config).await.expect("daemon starts");
    let vault = daemon.vault_store().expect("vault enabled");
    let owner = PrincipalId::new("/adapters/homekit-controller").expect("principal");

    let entry = vault
        .get(&owner, CONTROLLER_PAIRINGS_SECRET_NAME)
        .expect("vault read")
        .expect("controller pairings sealed in vault");
    assert_eq!(
        entry.metadata.kind,
        SecretKind::RadioKey {
            protocol: HOMEKIT_RADIO_PROTOCOL.to_string(),
        }
    );
    assert!(
        !home.path().join("homekit-controller-pairings.json").exists(),
        "plaintext controller pairing file must not be created when vault is enabled"
    );
    daemon.shutdown().await.expect("daemon stops");

    // Existing 0600 controller pairing file is migrated atomically into the vault and removed.
    let mig_home = TempHome::new("hkctrl-migrate");
    let legacy_file = mig_home.path().join("homekit-controller-pairings.json");
    let legacy_store =
        wrath_adapter_homekit_controller::FileControllerStore::load_or_create(
            &legacy_file,
            b"wrath-controller",
        )
        .expect("create legacy controller file");
    let expected_id =
        wrath_adapter_homekit_controller::ControllerPairingStore::identity(&legacy_store)
            .id()
            .to_vec();
    drop(legacy_store);
    assert!(legacy_file.exists(), "legacy controller file exists before migration");

    let mig_config = parse_runtime_config(
        mig_home.path(),
        true,
        &format!(
            r#"
[homekit_controller]
enabled = true
target = "{target}"
"#
        ),
    );
    let daemon = DaemonRuntime::start(mig_config).await.expect("daemon starts");
    let vault = daemon.vault_store().expect("vault enabled");
    let migrated = vault
        .get(&owner, CONTROLLER_PAIRINGS_SECRET_NAME)
        .expect("vault read")
        .expect("migrated controller pairings in vault");
    let sealed_json: Value =
        serde_json::from_slice(migrated.value.as_bytes()).expect("valid controller pairing JSON");
    let migrated_id: Vec<u8> = serde_json::from_value(sealed_json["controller_id"].clone())
        .expect("controller_id bytes");
    assert_eq!(
        migrated_id, expected_id,
        "migrated controller vault entry must preserve exact controller identity"
    );
    assert!(
        !legacy_file.exists(),
        "legacy controller pairing file should be deleted after verified migration"
    );
    daemon.shutdown().await.expect("daemon stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_homekit_pairing_endpoint_uses_vault_and_survives_restart() {
    let home = TempHome::new("hk-pairing-vault");
    let extra = r#"
[homekit]
enabled = true
bind_addr = "127.0.0.1:0"
advertise_mdns = false
"#;
    let config = parse_runtime_config(home.path(), true, extra);
    let daemon = DaemonRuntime::start(config).await.expect("daemon starts");
    let vault = daemon.vault_store().expect("vault enabled");
    let owner = PrincipalId::new("/adapters/homekit").expect("principal");
    let plaintext_file = home.path().join("homekit-pairings.json");

    let sealed = vault
        .get(&owner, BRIDGE_PAIRINGS_SECRET_NAME)
        .expect("vault read")
        .expect("bridge pairings sealed in vault");
    let sealed_json: Value =
        serde_json::from_slice(sealed.value.as_bytes()).expect("valid sealed pairing JSON");
    let expected_code = sealed_json["setup_code"]
        .as_str()
        .expect("setup_code in vault")
        .to_string();
    assert!(
        !plaintext_file.exists(),
        "plaintext pairing file must not exist after startup"
    );

    // 1. HTTP pairing endpoint returns the vault's setup code without creating a plaintext file.
    let client = reqwest::Client::new();
    let response = client
        .get(format!(
            "http://{}/v1/integrations/homekit/pairing",
            daemon.http_addr()
        ))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/integrations/homekit/pairing");
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.expect("pairing JSON");
    assert_eq!(body["setup_code"].as_str(), Some(expected_code.as_str()));
    assert!(
        body["setup_uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("X-HM://")),
        "expected setup_uri: {body}"
    );
    assert_eq!(body["paired"], json!(false));
    assert_eq!(body["locked"], json!(false));
    assert!(
        !plaintext_file.exists(),
        "GET /v1/integrations/homekit/pairing must not create homekit-pairings.json"
    );

    // 2. CLI `wrathd homekit` also reads from the vault without creating a plaintext file.
    let cli_cfg = home.path().join("cli-wrath.toml");
    let d = home.path().display();
    std::fs::write(
        &cli_cfg,
        format!(
            r#"[daemon]
bus_id = "native-wire-e2e"
data_dir = "{d}"
state_db = "{d}/state.db"

[vault]
enabled = true
path = "{d}/vault.bin"
passphrase = "${{WRATH_VAULT_KEY}}"

[homekit]
enabled = true
bind_addr = "127.0.0.1:0"
advertise_mdns = false
"#
        ),
    )
    .expect("write cli config");
    let cli_output = tokio::time::timeout(
        CHECK_TIMEOUT,
        AsyncCommand::new(env!("CARGO_BIN_EXE_wrathd"))
            .arg("--config")
            .arg(&cli_cfg)
            .arg("homekit")
            .env("HOME", home.path())
            .env("WRATH_VAULT_KEY", VAULT_PASSPHRASE)
            .env("WRATH_ROOT_TOKEN", ROOT_TOKEN)
            .env_remove("WRATH_CONFIG")
            .current_dir(home.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("wrathd homekit finished")
    .expect("wrathd homekit output");
    let cli_stdout = String::from_utf8_lossy(&cli_output.stdout);
    let cli_stderr = String::from_utf8_lossy(&cli_output.stderr);
    assert_eq!(
        cli_output.status.code(),
        Some(0),
        "wrathd homekit failed:\nstdout: {cli_stdout}\nstderr: {cli_stderr}"
    );
    assert!(
        cli_stdout.contains(&expected_code),
        "wrathd homekit should print vault setup code {expected_code}:\n{cli_stdout}"
    );
    assert!(
        !plaintext_file.exists(),
        "wrathd homekit must not create homekit-pairings.json"
    );

    // 3. Restarting the daemon succeeds cleanly without MigrationConflict and keeps the code.
    daemon.shutdown().await.expect("first daemon stops");
    let restarted_config = parse_runtime_config(home.path(), true, extra);
    let restarted = DaemonRuntime::start(restarted_config)
        .await
        .expect("restarted daemon starts without MigrationConflict");
    let response = client
        .get(format!(
            "http://{}/v1/integrations/homekit/pairing",
            restarted.http_addr()
        ))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("GET /v1/integrations/homekit/pairing after restart");
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.expect("pairing JSON after restart");
    assert_eq!(body["setup_code"].as_str(), Some(expected_code.as_str()));
    assert!(!plaintext_file.exists());
    restarted.shutdown().await.expect("restarted daemon stops");

    // 4. Removing managed Apple Home deletes the sealed vault slot so re-adding resets it.
    let remove_home = TempHome::new("hk-remove-vault");
    let remove_cfg = parse_runtime_config(remove_home.path(), true, "");
    let remove_daemon = DaemonRuntime::start(remove_cfg)
        .await
        .expect("daemon starts");
    let remove_vault = remove_daemon.vault_store().expect("vault enabled");
    let free = std::net::TcpListener::bind("127.0.0.1:0").expect("pick free port");
    let port = free.local_addr().expect("free addr").port();
    drop(free);

    let add_resp = client
        .post(format!(
            "http://{}/v1/integrations/homekit",
            remove_daemon.http_addr()
        ))
        .bearer_auth(ROOT_TOKEN)
        .json(&json!({ "values": { "port": port, "listen_address": "127.0.0.1" } }))
        .send()
        .await
        .expect("POST /v1/integrations/homekit");
    assert_eq!(add_resp.status(), 201);
    assert!(
        remove_vault
            .get(&owner, BRIDGE_PAIRINGS_SECRET_NAME)
            .expect("vault read")
            .is_some(),
        "adding managed homekit should seal pairings in vault"
    );

    let del_resp = client
        .delete(format!(
            "http://{}/v1/integrations/homekit",
            remove_daemon.http_addr()
        ))
        .bearer_auth(ROOT_TOKEN)
        .send()
        .await
        .expect("DELETE /v1/integrations/homekit");
    assert_eq!(del_resp.status(), 200);
    assert!(
        remove_vault
            .get(&owner, BRIDGE_PAIRINGS_SECRET_NAME)
            .expect("vault read")
            .is_none(),
        "removing homekit must delete its sealed vault pairing slot"
    );
    remove_daemon.shutdown().await.expect("remove daemon stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_homekit_controllers_use_order_independent_vault_slots() {
    let home = TempHome::new("hkctrl-multi");
    let d1 = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dummy 1");
    let target1 = d1.local_addr().expect("addr 1");
    let d2 = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dummy 2");
    let target2 = d2.local_addr().expect("addr 2");
    drop((d1, d2));

    let garage_path = home.path().join("garage-pairings.json");
    let lock_path = home.path().join("lock-pairings.json");
    let garage_slot = controller_pairing_slot_name("/homekit/garage");
    let lock_slot = controller_pairing_slot_name("/homekit/lock");
    let owner = PrincipalId::new("/adapters/homekit-controller").expect("principal");

    // Start with a disabled default block + two enabled controllers in [[homekit_controllers]].
    let initial_cfg = parse_runtime_config(
        home.path(),
        true,
        &format!(
            r#"
[homekit_controller]
enabled = false

[[homekit_controllers]]
enabled = true
target = "{target1}"
owned_prefix = "/homekit/garage"
pairing_store_path = "{}"

[[homekit_controllers]]
enabled = true
target = "{target2}"
owned_prefix = "/homekit/lock"
pairing_store_path = "{}"
"#,
            garage_path.display(),
            lock_path.display()
        ),
    );
    let daemon = DaemonRuntime::start(initial_cfg)
        .await
        .expect("initial multi-controller daemon starts");
    let vault = daemon.vault_store().expect("vault enabled");

    assert!(
        vault
            .get(&owner, CONTROLLER_PAIRINGS_SECRET_NAME)
            .expect("vault read")
            .is_none(),
        "disabled default controller must not claim default slot"
    );
    assert!(
        vault
            .get(&owner, garage_slot.as_str())
            .expect("vault read")
            .is_some(),
        "garage controller sealed under prefix-derived slot"
    );
    let lock_before = vault
        .get(&owner, lock_slot.as_str())
        .expect("vault read")
        .expect("lock controller sealed under prefix-derived slot")
        .value
        .as_bytes()
        .to_vec();
    daemon.shutdown().await.expect("initial daemon stops");

    // Remove the disabled [homekit_controller] and the first [[homekit_controllers]] entry:
    // the lock controller shifts from index 2 to index 0, yet keeps its exact vault slot.
    let edited_cfg = parse_runtime_config(
        home.path(),
        true,
        &format!(
            r#"
[[homekit_controllers]]
enabled = true
target = "{target2}"
owned_prefix = "/homekit/lock"
pairing_store_path = "{}"
"#,
            lock_path.display()
        ),
    );
    let restarted = DaemonRuntime::start(edited_cfg)
        .await
        .expect("edited daemon starts cleanly");
    let vault = restarted.vault_store().expect("vault enabled");
    let lock_after = vault
        .get(&owner, lock_slot.as_str())
        .expect("vault read")
        .expect("lock controller still in its original slot")
        .value
        .as_bytes()
        .to_vec();
    assert_eq!(
        lock_after, lock_before,
        "reordering or removing other controllers must not change a controller's vault slot or identity"
    );
    assert!(
        vault
            .get(&owner, CONTROLLER_PAIRINGS_SECRET_NAME)
            .expect("vault read")
            .is_none(),
        "non-/homekit controller must not migrate into default slot when shifted to index 0"
    );
    restarted.shutdown().await.expect("edited daemon stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_native_matter_starts_with_vault_and_seals_fabric_keys() {
    let home = TempHome::new("matter-native");
    let config = parse_runtime_config(
        home.path(),
        true,
        r#"
[matter]
enabled = true
mode = "native"
bind_addr = "127.0.0.1:0"
"#,
    );
    let daemon = DaemonRuntime::start(config).await.expect("daemon starts");
    let vault = daemon.vault_store().expect("vault enabled");
    let owner = PrincipalId::new("/adapters/matter-native").expect("principal");

    for secret_name in [
        FABRIC_ROOT_KEY_SECRET,
        FABRIC_ROOT_CERT_SECRET,
        FABRIC_IPK_EPOCH_KEY_SECRET,
        FABRIC_HUB_NOC_KEY_SECRET,
        FABRIC_HUB_NOC_CERT_SECRET,
    ] {
        let entry = vault
            .get(&owner, secret_name)
            .expect("vault read")
            .unwrap_or_else(|| panic!("expected native Matter fabric secret '{secret_name}' in vault"));
        assert_eq!(
            entry.metadata.kind,
            SecretKind::RadioKey {
                protocol: MATTER_RADIO_PROTOCOL.to_string(),
            }
        );
    }

    daemon.shutdown().await.expect("daemon stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrathd_check_validates_native_zigbee_vault_and_local_stream_addr() {
    let home = TempHome::new("zigbee-native");

    // 1. Native Zigbee without vault fails check with a plain sentence and fix line.
    let no_vault = home.write_config(
        false,
        r#"
[zigbee]
enabled = true
mode = "native"
stream_addr = "127.0.0.1:6638"
"#,
    );
    let (code, output) = home.run_check(&no_vault).await;
    assert_eq!(code, Some(2), "native Zigbee without vault must fail:\n{output}");
    assert!(
        output.contains("the vault is turned off"),
        "expected plain sentence about vault being off:\n{output}"
    );
    assert!(
        output.contains("Fix: set enabled = true under [vault]"),
        "expected plain fix line:\n{output}"
    );

    // 2. Native Zigbee without stream_addr fails check.
    let missing_addr = home.write_config(
        true,
        r#"
[zigbee]
enabled = true
mode = "native"
"#,
    );
    let (code, output) = home.run_check(&missing_addr).await;
    assert_eq!(
        code,
        Some(2),
        "native Zigbee without stream_addr must fail:\n{output}"
    );

    // 3. Native Zigbee with a public IP or cloud metadata IP is refused.
    for bad_addr in ["8.8.8.8:6638", "169.254.169.254:6638", "0.0.0.0:6638"] {
        let public_addr = home.write_config(
            true,
            &format!(
                r#"
[zigbee]
enabled = true
mode = "native"
stream_addr = "{bad_addr}"
"#
            ),
        );
        let (code, output) = home.run_check(&public_addr).await;
        assert_eq!(
            code,
            Some(2),
            "native Zigbee with non-local stream_addr {bad_addr} must fail:\n{output}"
        );
        assert!(
            output.contains("not a home network address"),
            "expected plain local-address rejection for {bad_addr}:\n{output}"
        );
    }

    // 4. Native Zigbee with vault enabled and local stream_addr passes check.
    let valid_native = home.write_config(
        true,
        r#"
[zigbee]
enabled = true
mode = "native"
stream_addr = "127.0.0.1:6638"
"#,
    );
    let (code, output) = home.run_check(&valid_native).await;
    assert_eq!(
        code,
        Some(0),
        "native Zigbee with vault and local stream_addr must pass:\n{output}"
    );

    // 5. Default Z2M mode continues working with vault disabled.
    let z2m = home.write_config(
        false,
        r#"
[zigbee]
enabled = true
host = "192.168.1.20"
allowed_cidrs = ["192.168.1.20/32"]
"#,
    );
    let (code, output) = home.run_check(&z2m).await;
    assert_eq!(
        code,
        Some(0),
        "default Z2M Zigbee with vault disabled must pass:\n{output}"
    );

    let parsed = DaemonConfig::from_toml_str_with_env(
        "[daemon]\ndata_dir = \"/tmp/t\"\n[zigbee]\nenabled = true\nhost = \"192.168.1.20\"\nallowed_cidrs = [\"192.168.1.20/32\"]\n",
        test_env,
    )
    .expect("z2m config parses");
    assert_eq!(parsed.zigbee.expect("zigbee").mode, ZigbeeMode::Z2m);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_native_zigbee_starts_over_local_tcp_stream_with_vault() {
    use tokio::io::AsyncReadExt as _;

    let home = TempHome::new("zigbee-native-run");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback EZSP mock");
    let stream_addr = listener.local_addr().expect("listener addr");

    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let server_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let _ = accepted_tx.send(buf[..n].to_vec());
            // Keep the stream open until the task is aborted on shutdown.
            let mut sink = [0u8; 64];
            while sock.read(&mut sink).await.unwrap_or(0) > 0 {}
        }
    });

    let config = parse_runtime_config(
        home.path(),
        true,
        &format!(
            r#"
[zigbee]
enabled = true
mode = "native"
stream_addr = "{stream_addr}"
"#
        ),
    );
    let daemon = DaemonRuntime::start(config).await.expect("daemon starts");

    // NativeZigbeeAdapter dials the local TCP bridge and sends initial ASHv2 framing bytes.
    let first_bytes = tokio::time::timeout(Duration::from_secs(5), accepted_rx)
        .await
        .expect("native Zigbee connected to local stream_addr in time")
        .expect("bridge received initial bytes");
    assert!(
        !first_bytes.is_empty(),
        "expected initial ASHv2 bytes from NativeZigbeeAdapter"
    );

    daemon.shutdown().await.expect("daemon stops");
    server_task.abort();
}

#[tokio::test]
async fn daemon_esphome_mdns_bridge_parses_local_nodes_and_rejects_public_ips() {
    let home = TempHome::new("esphome-mdns");
    let config = parse_runtime_config(home.path(), false, "");
    let daemon = DaemonRuntime::start(config).await.expect("daemon starts");

    let fixed_now = DateTime::from_timestamp(1_760_000_000, 0).expect("valid timestamp");
    let fixed_exp = DateTime::from_timestamp(1_760_003_600, 0).expect("valid timestamp");
    for schema in wrath_adapter_discovery::schemas::all_discovery_schemas() {
        let _ = daemon.bus().schemas().register(schema);
    }
    let discovery_path = Path::new("/adapters/discovery/mdns").expect("path");
    let discovery_thing = daemon
        .bus()
        .paths()
        .register(
            discovery_path.clone(),
            vec![
                wrath_adapter_discovery::schemas::discovery_found(),
                wrath_adapter_discovery::schemas::discovery_lost(),
            ],
            Vec::new(),
        )
        .expect("mount test discovery thing");

    let emit_found = |payload: &DiscoveryFoundPayload| {
        let event = Event::fact(
            discovery_thing,
            discovery_path.clone(),
            wrath_adapter_discovery::schemas::discovery_found(),
            serde_json::to_value(payload).expect("serialize found"),
            PrincipalId::root(),
            Origin::Adapter,
        );
        daemon.bus().emit(event).expect("emit discovery.found@1");
    };

    // 1. Public-only ESPHome mDNS advertisement must be rejected.
    emit_found(&DiscoveryFoundPayload {
        fingerprint: "fp-public".to_string(),
        transport: DiscoveryTransport::Mdns,
        scope: "lan".to_string(),
        service_type: "_esphomelib._tcp.local.".to_string(),
        instance_name: "public-node".to_string(),
        host: Some("public-node.local".to_string()),
        addresses: vec!["8.8.8.8".to_string(), "169.254.169.254".to_string()],
        port: Some(6053),
        location: None,
        properties: BTreeMap::from([("board".to_string(), "esp32".to_string())]),
        ttl_secs: 120,
        first_seen: fixed_now,
        last_seen: fixed_now,
        expires_at: fixed_exp,
        matched_adapters: Vec::new(),
    });

    // 2. Valid local ESPHome node with TXT records and Noise encryption.
    let attic = DiscoveryFoundPayload {
        fingerprint: "fp-attic".to_string(),
        transport: DiscoveryTransport::Mdns,
        scope: "lan".to_string(),
        service_type: "_esphomelib._tcp".to_string(),
        instance_name: "attic-node._esphomelib._tcp.local.".to_string(),
        host: Some("attic-node.local".to_string()),
        addresses: vec!["8.8.8.8".to_string(), "192.168.1.55".to_string()],
        port: Some(6053),
        location: None,
        properties: BTreeMap::from([
            ("mac".to_string(), "AA:BB:CC:DD:EE:FF".to_string()),
            ("version".to_string(), "2025.3.0".to_string()),
            ("board".to_string(), "esp32dev".to_string()),
            ("platform".to_string(), "ESP32".to_string()),
            ("friendly_name".to_string(), "Attic Sensor".to_string()),
            (
                "api_encryption".to_string(),
                "Noise_NNpsk0_25519_ChaChaPoly_SHA256".to_string(),
            ),
        ]),
        ttl_secs: 120,
        first_seen: fixed_now,
        last_seen: fixed_now,
        expires_at: fixed_exp,
        matched_adapters: Vec::new(),
    };
    emit_found(&attic);

    // Wait for the mDNS bridge to surface the valid local node.
    let nodes = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let current = daemon.discovered_esphome_nodes();
            if !current.is_empty() {
                return current;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ESPHome mDNS bridge surfaced local node");

    assert_eq!(nodes.len(), 1, "public-only node must never be surfaced: {nodes:?}");
    let node = &nodes[0];
    assert_eq!(node.name, "attic-node");
    assert_eq!(node.address, "192.168.1.55".parse::<IpAddr>().unwrap());
    assert_eq!(node.port, 6053);
    assert_eq!(node.mac.as_deref(), Some("aabbccddeeff"));
    assert_eq!(node.version.as_deref(), Some("2025.3.0"));
    assert_eq!(node.board.as_deref(), Some("esp32dev"));
    assert_eq!(node.platform.as_deref(), Some("ESP32"));
    assert_eq!(node.friendly_name.as_deref(), Some("Attic Sensor"));
    assert_eq!(node.encryption, ApiEncryption::Noise);
    assert!(node.requires_encryption_key());

    // 3. discovery.lost@1 removes the discovered ESPHome node.
    let lost = DiscoveryLostPayload {
        fingerprint: "fp-attic".to_string(),
        transport: DiscoveryTransport::Mdns,
        scope: "lan".to_string(),
        service_type: "_esphomelib._tcp".to_string(),
        instance_name: "attic-node".to_string(),
        reason: LostReason::TtlExpired,
        matched_adapters: Vec::new(),
        lost_at: fixed_exp,
    };
    let emit_lost = |fingerprint: &str| {
        let mut payload = serde_json::to_value(&lost).unwrap();
        payload["fingerprint"] = json!(fingerprint);
        daemon.bus().emit(Event::fact(
            discovery_thing, discovery_path.clone(), wrath_adapter_discovery::schemas::discovery_lost(),
            payload, PrincipalId::root(), Origin::Adapter,
        )).expect("emit discovery.lost@1");
    };
    // Queue both kinds before the bridge runs. A later found must win,
    // and a later lost for the same fingerprint must withdraw the node.
    for n in 0..16 {
        let mut update = attic.clone();
        update.fingerprint = format!("node-{n}");
        update.port = Some(6100 + n);
        if n % 2 == 0 {
            emit_lost(&update.fingerprint);
            emit_found(&update);
        } else {
            emit_found(&update);
            emit_lost(&update.fingerprint);
        }
    }
    let mut marker = attic.clone();
    marker.fingerprint = "marker".into();
    marker.port = Some(6055);
    emit_found(&marker);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !daemon.discovered_esphome_nodes().iter().any(|node| node.port == 6055) {
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let current = daemon.discovered_esphome_nodes();
    for n in 0..16 {
        assert_eq!(current.iter().any(|node| node.port == 6100 + n), n % 2 == 0, "node-{n}");
        emit_lost(&format!("node-{n}"));
    }
    emit_lost("marker");
    emit_lost("fp-attic");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if daemon.discovered_esphome_nodes().is_empty() {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ESPHome mDNS bridge removed lost node");

    daemon.shutdown().await.expect("daemon stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrathd_check_and_config_round_trip_hue_allow_insecure_http() {
    let home = TempHome::new("hue-insecure-http");

    // 1. Default omits allow_insecure_http -> defaults to false, preserving pinned HTTPS.
    let default_toml = r#"
[daemon]
data_dir = "/tmp/t"

[hue]
enabled = true
base_url = "https://192.168.1.11"
application_key = "${WRATH_ROOT_TOKEN}"
allowed_cidrs = ["192.168.1.11/32"]
"#;
    let parsed_default =
        DaemonConfig::from_toml_str_with_env(default_toml, test_env).expect("default hue parses");
    assert!(
        !parsed_default.hue.expect("hue section").allow_insecure_http,
        "hue.allow_insecure_http must default to false"
    );

    let default_cfg = home.write_config(
        false,
        r#"
[hue]
enabled = true
base_url = "https://192.168.1.11"
application_key = "${WRATH_ROOT_TOKEN}"
allowed_cidrs = ["192.168.1.11/32"]
"#,
    );
    let (code, output) = home.run_check(&default_cfg).await;
    assert_eq!(code, Some(0), "default Hue HTTPS config must pass check:\n{output}");

    // 2. Explicit allow_insecure_http = true round-trips and passes wrathd check.
    let insecure_toml = r#"
[daemon]
data_dir = "/tmp/t"

[hue]
enabled = true
base_url = "http://192.168.1.11"
application_key = "${WRATH_ROOT_TOKEN}"
allowed_cidrs = ["192.168.1.11/32"]
allow_insecure_http = true
"#;
    let parsed_insecure = DaemonConfig::from_toml_str_with_env(insecure_toml, test_env)
        .expect("explicit allow_insecure_http parses");
    assert!(
        parsed_insecure.hue.expect("hue section").allow_insecure_http,
        "hue.allow_insecure_http = true must round-trip"
    );

    let insecure_cfg = home.write_config(
        false,
        r#"
[hue]
enabled = true
base_url = "http://192.168.1.11"
application_key = "${WRATH_ROOT_TOKEN}"
allowed_cidrs = ["192.168.1.11/32"]
allow_insecure_http = true
"#,
    );
    let (code, output) = home.run_check(&insecure_cfg).await;
    assert_eq!(
        code,
        Some(0),
        "Hue config with allow_insecure_http = true must pass check:\n{output}"
    );
}

const DEVICE: &str = "40000000-0000-4000-8000-000000000011";
const ROOM: &str = "40000000-0000-4000-8000-000000000111";
const LIGHT: &str = "40000000-0000-4000-8000-000000000311";
const SCENE: &str = "40000000-0000-4000-8000-000000000511";

fn hue_collection(collection: &str, light: &str) -> Value {
    match collection {
        "device" => json!([{
            "id": DEVICE, "metadata": {"name": format!("{light} Device")},
            "services": [{"rid": LIGHT, "rtype": "light"}]
        }]),
        "room" => json!([{
            "id": ROOM, "metadata": {"name": "Gästrum", "archetype": "bedroom"},
            "children": [{"rid": DEVICE, "rtype": "device"}],
            "services": [{"rid": "40000000-0000-4000-8000-000000000211", "rtype": "grouped_light"}]
        }]),
        "light" => json!([{
            "id": LIGHT, "type": "light", "owner": {"rid": DEVICE, "rtype": "device"},
            "metadata": {"name": light, "archetype": "ceiling_round"},
            "on": {"on": true}, "dimming": {"brightness": 80.0}
        }]),
        "scene" => json!([{
            "id": SCENE, "type": "scene", "metadata": {"name": "Dimrad"},
            "group": {"rid": ROOM, "rtype": "room"}, "status": {"active": "inactive"}
        }]),
        _ => json!([]),
    }
}

async fn start_mock_hue_bridge() -> (String, Arc<AtomicBool>) {
    let renamed = Arc::new(AtomicBool::new(false));
    let router = Router::new()
        .route("/clip/v2/resource/{collection}", get(
            |State(flag): State<Arc<AtomicBool>>, headers: HeaderMap, AxumPath(collection): AxumPath<String>| async move {
                if headers.get(HUE_APP_KEY_HEADER).and_then(|v| v.to_str().ok()) != Some(HUE_APP_KEY) {
                    return axum::http::StatusCode::FORBIDDEN.into_response();
                }
                let light = if flag.load(Ordering::Relaxed) { "Sänglampa" } else { "Taklampa" };
                Json(json!({"errors": [], "data": hue_collection(&collection, light)})).into_response()
            },
        ))
        .route("/eventstream/clip/v2", get(|headers: HeaderMap| async move {
            if headers.get(HUE_APP_KEY_HEADER).and_then(|v| v.to_str().ok()) != Some(HUE_APP_KEY) {
                return axum::http::StatusCode::FORBIDDEN.into_response();
            }
            // Discovery waits for the SSE headers. Only the event body stays idle.
            let events = futures_util::stream::pending::<
                Result<axum::response::sse::Event, std::convert::Infallible>,
            >();
            axum::response::Sse::new(events).into_response()
        }))
        .with_state(renamed.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{addr}"), renamed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hue_paths_persist_gastrum_room_across_restart_and_rename() {
    let home = TempHome::new("hue-gastrum");
    let (base_url, renamed) = start_mock_hue_bridge().await;
    let extra = format!(r#"
[hue]
enabled = true
base_url = "{base_url}"
application_key = "${{WRATH_HUE_KEY}}"
allow_insecure_http = true
allowed_cidrs = ["127.0.0.1/32"]
"#);
    let config = parse_runtime_config(home.path(), false, &extra);
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().unwrap();
    let mut first_ids = None;
    for light in ["Taklampa", "Sänglampa"] {
        renamed.store(first_ids.is_some(), Ordering::Relaxed);
        let daemon = DaemonRuntime::start(config.clone()).await.expect("daemon starts");
        let expected = [
            ("room", ROOM, "/hue/rooms/g-strum", "Gästrum"),
            ("light", LIGHT, "/hue/rooms/g-strum/taklampa", light),
            ("scene", SCENE, "/hue/rooms/g-strum/scenes/dimrad", "Dimrad"),
        ];
        for (_, _, path, name) in expected {
            wait_for_retained(&daemon, path, "name@1", &json!({"name": name})).await;
        }
        let get = async |resource: &str| {
            client.get(format!("http://{}/v1/{resource}", daemon.http_addr()))
                .bearer_auth(ROOT_TOKEN).send().await.unwrap().error_for_status().unwrap()
                .json::<Value>().await.unwrap()
        };
        let directory = get("devices?policy=true").await;
        let devices = directory["devices"].as_array().unwrap();
        let scenes = directory["integration_scenes"].as_array().unwrap();
        let rooms = get("rooms").await;
        let listed = rooms["rooms"].as_array().unwrap();
        assert!(listed.iter().any(|r| r["id"] == "g-strum" && r["name"] == "Gästrum" && r["device_count"] == 2));
        assert!(!listed.iter().any(|r| r["name"] == "G Strum"));
        let saved: Value = serde_json::from_slice(&std::fs::read(home.path().join("hue-paths.json")).unwrap()).unwrap();
        let ids = expected.map(|(kind, rid, path, name)| {
            assert_eq!(saved["paths"][format!("{kind}/{rid}")], path);
            let item = if kind == "scene" {
                assert!(devices.iter().all(|d| d["path"] != path));
                scenes.iter().find(|s| s["path"] == path).unwrap()
            } else {
                let device = devices.iter().find(|d| d["path"] == path).unwrap();
                assert_eq!(device["own_name"], name);
                device
            };
            assert_eq!(item["room"], "Gästrum");
            assert_eq!(item["name"], name);
            item["id"].as_str().unwrap().to_owned()
        });
        if let Some(first) = first_ids.replace(ids.clone()) {
            assert_eq!(first, ids);
        }
        daemon.shutdown().await.expect("daemon stops");
    }
}

fn test_paa_der(scalar_byte: u8, common_name: &str) -> Vec<u8> {
    use wrath_matter::clock::UnixTime;
    use wrath_matter::crypto::{PrivateKey, Signer};
    use wrath_matter::x509::{
        key_identifier, key_usage, oid, NameAttribute, TbsCertificate, X509Extension,
        NO_WELL_DEFINED_EXPIRATION,
    };

    let key = PrivateKey::from_bytes(&[scalar_byte; 32]).expect("valid test scalar");
    let public_key = key.public_key();
    let ski = key_identifier(&public_key).to_vec();
    let subject = vec![NameAttribute::utf8(oid::COMMON_NAME, common_name)];
    let tbs = TbsCertificate {
        serial: vec![0x01, scalar_byte],
        issuer: subject.clone(),
        not_before: UnixTime::from_unix_seconds(1_700_000_000),
        not_after: NO_WELL_DEFINED_EXPIRATION,
        subject,
        public_key,
        extensions: vec![
            X509Extension::BasicConstraints {
                is_ca: true,
                path_len: Some(1),
            },
            X509Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
            X509Extension::SubjectKeyId(ski.clone()),
            X509Extension::AuthorityKeyId(ski),
        ],
    };
    tbs.sign(&key).expect("sign test PAA")
}

fn test_cd_signer_der(scalar_byte: u8, common_name: &str) -> Vec<u8> {
    use wrath_matter::clock::UnixTime;
    use wrath_matter::crypto::{PrivateKey, Signer};
    use wrath_matter::x509::{
        key_identifier, key_usage, oid, NameAttribute, TbsCertificate, X509Extension,
        NO_WELL_DEFINED_EXPIRATION,
    };

    let key = PrivateKey::from_bytes(&[scalar_byte; 32]).expect("valid test scalar");
    let public_key = key.public_key();
    let ski = key_identifier(&public_key).to_vec();
    let subject = vec![NameAttribute::utf8(oid::COMMON_NAME, common_name)];
    let tbs = TbsCertificate {
        serial: vec![0x02, scalar_byte],
        issuer: subject.clone(),
        not_before: UnixTime::from_unix_seconds(1_700_000_000),
        not_after: NO_WELL_DEFINED_EXPIRATION,
        subject,
        public_key,
        extensions: vec![
            X509Extension::BasicConstraints {
                is_ca: false,
                path_len: None,
            },
            X509Extension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
            X509Extension::SubjectKeyId(ski),
        ],
    };
    tbs.sign(&key).expect("sign test CD signer")
}

fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("ascii base64"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrathd_check_validates_matter_paa_and_cd_trust_dirs() {
    let home = TempHome::new("matter-trust-check");

    // 1. Missing paa_trust_dir is caught clearly by wrathd check.
    let missing_dir = home.path().join("does-not-exist-paa");
    let missing_cfg = home.write_config(
        true,
        &format!(
            "[matter]\nenabled = true\nmode = \"native\"\npaa_trust_dir = \"{}\"\n",
            missing_dir.display()
        ),
    );
    let (code, output) = home.run_check(&missing_cfg).await;
    assert_eq!(
        code,
        Some(2),
        "missing paa_trust_dir must fail wrathd check with exit code 2:\n{output}"
    );
    assert!(
        output.contains("paa_trust_dir") && output.contains("does not exist"),
        "expected clear error about missing paa_trust_dir:\n{output}"
    );

    // 2. paa_trust_dir pointing to a regular file fails clearly.
    let file_not_dir = home.path().join("not-a-dir.pem");
    std::fs::write(&file_not_dir, b"not a directory").expect("write file");
    let file_cfg = home.write_config(
        true,
        &format!(
            "[matter]\nenabled = true\nmode = \"native\"\npaa_trust_dir = \"{}\"\n",
            file_not_dir.display()
        ),
    );
    let (code, output) = home.run_check(&file_cfg).await;
    assert_eq!(
        code,
        Some(2),
        "file path for paa_trust_dir must fail wrathd check:\n{output}"
    );
    assert!(
        output.contains("paa_trust_dir"),
        "expected clear error naming paa_trust_dir:\n{output}"
    );

    // 3. Valid paa_trust_dir with both .der and .pem PAA roots + valid cd_trust_dir passes check.
    let paa_dir = home.path().join("paa-roots");
    let cd_dir = home.path().join("cd-signers");
    std::fs::create_dir_all(&paa_dir).expect("create paa_dir");
    std::fs::create_dir_all(&cd_dir).expect("create cd_dir");

    let paa_der = test_paa_der(0x11, "Wrath Test PAA DER");
    let paa_pem = der_to_pem(&test_paa_der(0x22, "Wrath Test PAA PEM"));
    let cd_pem = der_to_pem(&test_cd_signer_der(0x33, "Wrath Test CD Signer"));
    std::fs::write(paa_dir.join("root-a.der"), &paa_der).expect("write der");
    std::fs::write(paa_dir.join("root-b.pem"), &paa_pem).expect("write pem");
    std::fs::write(paa_dir.join("README.txt"), "ignored non-cert file").expect("write readme");
    std::fs::write(cd_dir.join("cd-signer.pem"), &cd_pem).expect("write cd pem");

    let valid_cfg = home.write_config(
        true,
        &format!(
            "[matter]\nenabled = true\nmode = \"native\"\npaa_trust_dir = \"{}\"\ncd_trust_dir = \"{}\"\n",
            paa_dir.display(),
            cd_dir.display()
        ),
    );
    let (code, output) = home.run_check(&valid_cfg).await;
    assert_eq!(
        code,
        Some(0),
        "valid paa_trust_dir and cd_trust_dir must pass wrathd check:\n{output}"
    );

    // 4. Missing cd_trust_dir is also caught clearly.
    let missing_cd = home.path().join("does-not-exist-cd");
    let missing_cd_cfg = home.write_config(
        true,
        &format!(
            "[matter]\nenabled = true\nmode = \"native\"\npaa_trust_dir = \"{}\"\ncd_trust_dir = \"{}\"\n",
            paa_dir.display(),
            missing_cd.display()
        ),
    );
    let (code, output) = home.run_check(&missing_cd_cfg).await;
    assert_eq!(
        code,
        Some(2),
        "missing cd_trust_dir must fail wrathd check:\n{output}"
    );
    assert!(
        output.contains("cd_trust_dir"),
        "expected clear error naming cd_trust_dir:\n{output}"
    );
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_matter_loads_pem_and_der_paa_roots_from_paa_trust_dir() {
    let home = TempHome::new("matter-trust-load");
    let paa_dir = home.path().join("paa");
    let cd_dir = home.path().join("cd");
    std::fs::create_dir_all(&paa_dir).expect("create paa_dir");
    std::fs::create_dir_all(&cd_dir).expect("create cd_dir");

    let der_root = test_paa_der(0x44, "Wrath Load Test PAA DER");
    let pem_root = der_to_pem(&test_paa_der(0x55, "Wrath Load Test PAA PEM"));
    let cd_der = test_cd_signer_der(0x66, "Wrath Load Test CD DER");
    let cd_pem = der_to_pem(&test_cd_signer_der(0x77, "Wrath Load Test CD PEM"));

    std::fs::write(paa_dir.join("01-root.der"), &der_root).expect("write paa der");
    std::fs::write(paa_dir.join("02-root.pem"), &pem_root).expect("write paa pem");
    std::fs::write(paa_dir.join("notes.txt"), "non-cert ignored").expect("write notes");
    std::fs::write(cd_dir.join("01-cd.der"), &cd_der).expect("write cd der");
    std::fs::write(cd_dir.join("02-cd.pem"), &cd_pem).expect("write cd pem");

    let paa_store =
        wrath_daemon::start_check::load_matter_paa_trust_dir(&paa_dir).expect("load paa dir");
    assert_eq!(
        paa_store.len(),
        2,
        "both .der and .pem PAA roots must load into PaaTrustStore"
    );

    let cd_store =
        wrath_daemon::start_check::load_matter_cd_trust_dir(&cd_dir).expect("load cd dir");
    assert_eq!(
        cd_store.len(),
        2,
        "both .der and .pem CD signers must load into CdTrustStore"
    );

    // Corrupted certificate file in paa_trust_dir is rejected clearly.
    let bad_dir = home.path().join("paa-bad");
    std::fs::create_dir_all(&bad_dir).expect("create bad_dir");
    std::fs::write(bad_dir.join("broken.der"), b"not-a-der-cert").expect("write broken der");
    let err = wrath_daemon::start_check::load_matter_paa_trust_dir(&bad_dir)
        .expect_err("broken DER must fail");
    assert!(
        err.contains("broken.der") && err.contains("paa_trust_dir"),
        "expected error naming broken file: {err}"
    );

    // Real daemon startup with native Matter + configured paa_trust_dir & cd_trust_dir succeeds.
    let config = parse_runtime_config(
        home.path(),
        true,
        &format!(
            "[matter]\nenabled = true\nmode = \"native\"\nbind_addr = \"127.0.0.1:0\"\npaa_trust_dir = \"{}\"\ncd_trust_dir = \"{}\"\n",
            paa_dir.display(),
            cd_dir.display()
        ),
    );
    let daemon = DaemonRuntime::start(config)
        .await
        .expect("daemon starts with configured Matter trust dirs");
    daemon.shutdown().await.expect("daemon stops cleanly");
}
