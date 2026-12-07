//! End-to-end tests for daemon wiring of native protocols and proxy helpers:
//!
//! 1. `totemd check` validates `[[helpers.proxies]]` (valid switch/sensor proxies with fallback
//!    and linear transforms pass; cycles and incompatible transforms such as Invert on
//!    temperature are rejected).
//! 2. `totemd check` rejects `[matter] mode = "native"` when `vault.enabled = false` with a
//!    clear plain sentence, accepts it when `vault.enabled = true`, and keeps default sidecar
//!    mode working unchanged.
//! 3. `totemd check` validates `[mqtt]` TLS and Z2M dedup options.
//! 4. Real daemon startup with `[[helpers.proxies]]` mirrors state from a helper switch and
//!    forwards switch requests cleanly.
//! 5. HomeKit bridge starts cleanly with `VaultPairingStore` when `vault.enabled = true`, seals
//!    its pairings in the vault without creating a plaintext file, and migrates an existing
//!    `0600` pairing file atomically into the vault.
//! 6. HomeKit controller seals its pairing identity in the vault when `vault.enabled = true`
//!    using stable, order-independent vault slot names derived from `owned_prefix`.
//! 7. HomeKit pairing endpoints (`GET /v1/integrations/homekit/pairing`, `totemd homekit`,
//!    and `DELETE /v1/integrations/homekit`) use the vault when enabled, never create a
//!    plaintext pairing file, and survive restarts without `MigrationConflict`.
//! 8. Native Matter mode starts cleanly with `vault.enabled = true` and seals its fabric keys
//!    in the vault as `SecretKind::RadioKey`.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::process::Command as AsyncCommand;
use totem_adapter_homekit::{
    FilePairingStore, PairingStore, BRIDGE_PAIRINGS_SECRET_NAME, CONTROLLER_PAIRINGS_SECRET_NAME,
    HOMEKIT_RADIO_PROTOCOL,
};
use totem_adapter_matter::native::{
    FABRIC_HUB_NOC_CERT_SECRET, FABRIC_HUB_NOC_KEY_SECRET, FABRIC_IPK_EPOCH_KEY_SECRET,
    FABRIC_ROOT_CERT_SECRET, FABRIC_ROOT_KEY_SECRET, MATTER_RADIO_PROTOCOL,
};
use totem_adapter_vault::SecretKind;
use totem_core::{Path, PrincipalId, SchemaName};
use totem_daemon::config::{DaemonConfig, MatterMode};
use totem_daemon::homekit_setup::controller_pairing_slot_name;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};
use uuid::Uuid;

const ROOT_TOKEN: &str = "totem_e2e_root_token_native_proto_0123456789";
const VAULT_PASSPHRASE: &str = "totem-e2e-native-protocols-vault-pass";
const HOMEKIT_SETUP_CODE: &str = "314-15-926";
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);

struct TempHome {
    dir: PathBuf,
}

impl TempHome {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("totem-native-wire-{tag}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn path(&self) -> &FsPath {
        &self.dir
    }

    fn write_config(&self, vault: bool, body: &str) -> PathBuf {
        let path = self.dir.join("totem.toml");
        let data_dir = self.dir.join("data");
        let vault_block = if vault {
            format!(
                "[vault]\nenabled = true\npath = \"{}/vault.bin\"\npassphrase = \"${{TOTEM_VAULT_KEY}}\"\n",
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
        .expect("write totem.toml");
        path
    }

    async fn run_check(&self, config: &FsPath) -> (Option<i32>, String) {
        let child = AsyncCommand::new(env!("CARGO_BIN_EXE_totemd"))
            .arg("--config")
            .arg(config)
            .arg("check")
            .env("HOME", &self.dir)
            .env("TOTEM_VAULT_KEY", VAULT_PASSPHRASE)
            .env("TOTEM_ROOT_TOKEN", ROOT_TOKEN)
            .env_remove("TOTEM_CONFIG")
            .current_dir(&self.dir)
            .kill_on_drop(true)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn totemd check");

        let output = tokio::time::timeout(CHECK_TIMEOUT, child.wait_with_output())
            .await
            .expect("totemd check finished within timeout")
            .expect("read totemd check output");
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
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "TOTEM_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        "TOTEM_HOMEKIT_CODE" => Some(HOMEKIT_SETUP_CODE.to_string()),
        _ => None,
    }
}

fn parse_runtime_config(dir: &FsPath, vault: bool, extra: &str) -> DaemonConfig {
    let d = dir.display();
    let vault_section = if vault {
        format!(
            "[vault]\nenabled = true\npath = \"{d}/vault.bin\"\npassphrase = \"${{TOTEM_VAULT_KEY}}\"\n"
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
root_token = "${{TOTEM_ROOT_TOKEN}}"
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
    let target_path = Path::new(path).expect("valid path");
    let schema_name = SchemaName::parse(schema).expect("valid schema");
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(thing) = daemon.bus().paths().resolve(&target_path) {
                if let Some(event) = daemon.bus().retained_event(thing, &schema_name) {
                    if &event.payload == expected {
                        return event.payload;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    match result {
        Ok(payload) => payload,
        Err(_) => {
            let current = daemon
                .bus()
                .paths()
                .resolve(&target_path)
                .and_then(|thing| daemon.bus().retained_event(thing, &schema_name))
                .map(|event| event.payload);
            panic!(
                "timed out waiting for {path} ({schema}) to equal {expected}; last value: {current:?}"
            );
        }
    }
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
async fn totemd_check_validates_helpers_proxies() {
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
async fn totemd_check_validates_native_matter_vault_requirement() {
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
async fn totemd_check_validates_mqtt_tls_and_z2m_dedup() {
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
setup_code = "${TOTEM_HOMEKIT_CODE}"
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
setup_code = "${TOTEM_HOMEKIT_CODE}"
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
        totem_adapter_homekit_controller::FileControllerStore::load_or_create(
            &legacy_file,
            b"totem-controller",
        )
        .expect("create legacy controller file");
    let expected_id =
        totem_adapter_homekit_controller::ControllerPairingStore::identity(&legacy_store)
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

    // 2. CLI `totemd homekit` also reads from the vault without creating a plaintext file.
    let cli_cfg = home.path().join("cli-totem.toml");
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
passphrase = "${{TOTEM_VAULT_KEY}}"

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
        AsyncCommand::new(env!("CARGO_BIN_EXE_totemd"))
            .arg("--config")
            .arg(&cli_cfg)
            .arg("homekit")
            .env("HOME", home.path())
            .env("TOTEM_VAULT_KEY", VAULT_PASSPHRASE)
            .env("TOTEM_ROOT_TOKEN", ROOT_TOKEN)
            .env_remove("TOTEM_CONFIG")
            .current_dir(home.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("totemd homekit finished")
    .expect("totemd homekit output");
    let cli_stdout = String::from_utf8_lossy(&cli_output.stdout);
    let cli_stderr = String::from_utf8_lossy(&cli_output.stderr);
    assert_eq!(
        cli_output.status.code(),
        Some(0),
        "totemd homekit failed:\nstdout: {cli_stdout}\nstderr: {cli_stderr}"
    );
    assert!(
        cli_stdout.contains(&expected_code),
        "totemd homekit should print vault setup code {expected_code}:\n{cli_stdout}"
    );
    assert!(
        !plaintext_file.exists(),
        "totemd homekit must not create homekit-pairings.json"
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