//! Round-trip tests for `totemd vault seal-secret` / `seal-oauth` / `list`.
//!
//! The CLI functions write into a real `EncryptedFileVault`, and the same file is then reopened
//! to prove the OAuth credential resolves through `EgressBroker::with_http_oauth` — the exact
//! wiring the daemon uses at startup. Secrets come from environment variables here, mirroring
//! the CLI's "never a flag" contract.

use std::path::PathBuf;
use std::sync::Arc;

use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

use totem_adapter_vault::{EgressBroker, VaultStore};
use totem_core::PrincipalId;
use totem_daemon::vault_cli;

const ADAPTER: &str = "/adapters/aladdin";
const OAUTH_NAME: &str = "aladdin_oauth";
const STATIC_NAME: &str = "partner_api_key";
const STATIC_VALUE: &str = "static-partner-key-value";
const REFRESH_VALUE: &str = "refresh-token-0";
const FRESH_ACCESS: &str = "daemon-fresh-access-token";

async fn token_endpoint() -> Json<Value> {
    Json(json!({
        "access_token": FRESH_ACCESS,
        "refresh_token": "refresh-token-1",
        "token_type": "Bearer",
        "expires_in": 3600,
    }))
}

async fn spawn_token_server() -> String {
    let app = Router::new().route("/oauth2/token", post(token_endpoint));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("mock token server binds a loopback port");
    let addr = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("mock token server serves");
    });
    format!("http://{addr}/oauth2/token")
}

struct Fixture {
    dir: PathBuf,
    config: PathBuf,
    vault: PathBuf,
    passphrase: String,
}

fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!("totem-vault-cli-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let suffix = Uuid::now_v7().to_string().replace('-', "_").to_uppercase();
    let key_env = format!("TOTEM_VAULT_CLI_KEY_{suffix}");
    let passphrase = "vault-cli-test-passphrase".to_string();
    std::env::set_var(&key_env, &passphrase);

    let vault = dir.join("vault.bin");
    let config = dir.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            r#"
[daemon]
bus_id = "totem-vault-cli-test"
data_dir = "{}"
state_db = "{}/state.db"

[vault]
enabled = true
path = "{}"
passphrase = "${{{key_env}}}"
"#,
            dir.display(),
            dir.display(),
            vault.display()
        ),
    )
    .expect("write config");

    Fixture {
        dir,
        config,
        vault,
        passphrase,
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn seal_secret_and_seal_oauth_round_trip_through_the_encrypted_vault() {
    let fixture = fixture();
    let suffix = Uuid::now_v7().to_string().replace('-', "_").to_uppercase();
    let static_env = format!("TOTEM_VAULT_CLI_STATIC_{suffix}");
    let refresh_env = format!("TOTEM_VAULT_CLI_REFRESH_{suffix}");
    std::env::set_var(&static_env, STATIC_VALUE);
    std::env::set_var(&refresh_env, REFRESH_VALUE);

    let token_url = spawn_token_server().await;

    let secret_report = vault_cli::seal_secret(
        &fixture.config,
        ADAPTER,
        STATIC_NAME,
        "api-key",
        &["127.0.0.1".to_string()],
        Some(&static_env),
    )
    .expect("the static secret seals");
    assert_eq!(secret_report["stored"]["name"], STATIC_NAME);
    assert_eq!(secret_report["stored"]["adapter"], ADAPTER);
    assert!(!secret_report.to_string().contains(STATIC_VALUE));

    let oauth_report = vault_cli::seal_oauth(
        &fixture.config,
        ADAPTER,
        OAUTH_NAME,
        &token_url,
        &["127.0.0.1".to_string()],
        None,
        None,
        Some(&refresh_env),
    )
    .expect("the OAuth credential seals");
    assert_eq!(oauth_report["stored"]["kind"], "oauth_token");
    assert_eq!(
        oauth_report["stored"]["access_token"],
        "refresh_on_first_use"
    );
    assert!(!oauth_report.to_string().contains(REFRESH_VALUE));

    // Metadata listing never contains a value.
    let listed = vault_cli::list(&fixture.config).expect("list succeeds");
    let listed_text = listed.to_string();
    assert!(!listed_text.contains(STATIC_VALUE), "{listed_text}");
    assert!(!listed_text.contains(REFRESH_VALUE), "{listed_text}");
    let names: Vec<&str> = listed["secrets"]
        .as_array()
        .expect("secrets array")
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert!(names.contains(&STATIC_NAME), "{listed_text}");
    assert!(names.contains(&OAUTH_NAME), "{listed_text}");

    // Reopen the file directly: the static value is sealed, and the OAuth credential starts with
    // an empty access token so the first resolve must refresh.
    let store = Arc::new(
        VaultStore::encrypted_file(&fixture.vault, fixture.passphrase.as_bytes())
            .expect("the vault reopens"),
    );
    let principal = PrincipalId::new(ADAPTER).expect("principal");
    let static_entry = store
        .get(&principal, STATIC_NAME)
        .expect("vault read")
        .expect("the static secret exists");
    assert_eq!(
        static_entry.value.as_str().expect("utf-8"),
        STATIC_VALUE,
        "the sealed static value round-trips"
    );
    let oauth_entry = store
        .get(&principal, OAUTH_NAME)
        .expect("vault read")
        .expect("the OAuth access-token entry exists");
    assert!(
        oauth_entry.value.is_empty(),
        "seal-oauth stores an empty access token so the first request refreshes"
    );
    assert!(
        store
            .get(&principal, "__oauth_bundle:aladdin_oauth")
            .expect("vault read")
            .is_some(),
        "the full refresh bundle is sealed"
    );

    // The daemon's production broker wiring resolves the sealed credential over HTTP.
    let broker = EgressBroker::with_http_oauth(Arc::clone(&store));
    let resolved = broker
        .oauth()
        .resolve_if_oauth(&principal, OAUTH_NAME)
        .await
        .expect("the broker refreshes")
        .expect("an OAuth entry exists");
    assert_eq!(
        resolved.value.as_str().expect("utf-8"),
        FRESH_ACCESS,
        "the first resolve must refresh and return the fresh token"
    );
}

/// A different key in place of the hub's `vault.key` must be refused before the vault is read
/// or written, naming the key file, instead of sealing a record no key can ever open again.
#[test]
fn a_replaced_vault_key_is_refused_and_nothing_is_sealed_under_it() {
    let dir = std::env::temp_dir().join(format!("totem-vault-cli-key-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let vault = dir.join("vault.bin");
    let config = dir.join("totem.toml");
    std::fs::write(
        &config,
        format!(
            "[daemon]\nbus_id = \"totem-vault-key-test\"\ndata_dir = \"{0}\"\n\
             state_db = \"{0}/state.db\"\n\n[vault]\nenabled = true\npath = \"{1}\"\n",
            dir.display(),
            vault.display()
        ),
    )
    .expect("write config");
    let suffix = Uuid::now_v7().to_string().replace('-', "_").to_uppercase();
    let value_env = format!("TOTEM_VAULT_CLI_VALUE_{suffix}");
    std::env::set_var(&value_env, STATIC_VALUE);

    vault_cli::seal_secret(
        &config,
        "/adapters/hue",
        "hue_key",
        "api-key",
        &["192.0.2.11".into()],
        Some(&value_env),
    )
    .expect("the first secret seals with the hub's own key");
    let key_file = dir.join("vault.key");
    assert!(key_file.exists(), "the hub made its own vault key");
    std::fs::write(&key_file, "AnotherWellFormedKeyThatDidNotSealThisVault0\n").expect("swap key");
    let before = std::fs::read(&vault).expect("vault file");

    let error = vault_cli::seal_secret(
        &config,
        "/adapters/mqtt",
        "mqtt_pass",
        "password",
        &["127.0.0.1".into()],
        Some(&value_env),
    )
    .expect_err("sealing under a key that did not seal the vault must be refused");
    let text = error.to_string();
    assert!(
        text.contains("not the key that sealed this vault"),
        "{text}"
    );
    assert!(
        text.contains(&key_file.display().to_string()),
        "the refusal names the key file: {text}"
    );
    assert!(text.contains("Fix:"), "{text}");
    assert_eq!(
        std::fs::read(&vault).expect("vault file"),
        before,
        "nothing was written"
    );

    let listed = vault_cli::list(&config).expect_err("listing with the wrong key is refused too");
    assert!(
        listed
            .to_string()
            .contains("not the key that sealed this vault"),
        "{listed}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_slash_separated_handle_is_refused_as_a_secret_name() {
    let fixture = fixture();
    let suffix = Uuid::now_v7().to_string().replace('-', "_").to_uppercase();
    let static_env = format!("TOTEM_VAULT_CLI_STATIC_{suffix}");
    std::env::set_var(&static_env, STATIC_VALUE);

    // `secret://adapters/aladdin/oauth` normalizes to a name containing `/`, which the egress
    // broker rejects as an invalid placeholder. The CLI refuses it for the same reason.
    let error = vault_cli::seal_secret(
        &fixture.config,
        ADAPTER,
        "adapters/aladdin/oauth",
        "api-key",
        &["127.0.0.1".to_string()],
        Some(&static_env),
    )
    .expect_err("a slash-separated handle must not be accepted as a name");
    assert!(
        error.to_string().contains("bare vault secret name"),
        "unexpected error: {error}"
    );
}
