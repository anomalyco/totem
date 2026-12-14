//! `wrathd vault` subcommands: seal a static secret or an OAuth credential into the encrypted
//! vault, and list the sealed metadata.
//!
//! # Naming convention
//!
//! A secret is always keyed by `(adapter_id, secret_name)`:
//!
//! - `--adapter` is the full principal path the adapter runs as, for example
//!   `/adapters/aladdin`;
//! - `--name` is the **bare** secret name, for example `aladdin_oauth`.
//!
//! An adapter passes `Authorization: Bearer secret://aladdin_oauth`; the egress broker strips
//! the `secret://` prefix and looks up `(manifest.principal, "aladdin_oauth")`. It does **not**
//! treat a slash-separated handle (`secret://adapters/aladdin/oauth`) as a path: `/` is not a
//! legal secret-name byte, so such a handle is refused as an invalid placeholder. The name
//! sealed here must therefore be exactly the bare name behind the handle, for exactly the
//! adapter's principal.
//!
//! Secret values are read from an environment variable or stdin, never from a command-line
//! flag, so they do not appear in the process list or shell history.

use std::io::Read as _;
use std::path::Path;

use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use wrath_adapter_vault::{
    is_valid_secret_name, OAuthBroker, OAuthCredential, SecretEntry, SecretKind, SecretValue,
    VaultStore,
};
use wrath_core::PrincipalId;
use zeroize::Zeroizing;

use crate::config::DaemonConfig;

/// CLI result carrying a JSON report for `main` to print.
pub type VaultCliResult = Result<Value, Box<dyn std::error::Error>>;

/// Seals one static secret (`api-key`, `bearer-token` or `password`) into the vault.
///
/// The value comes from `value_env` when set, otherwise from stdin. It is rejected when empty.
pub fn seal_secret(
    config_path: &Path,
    adapter: &str,
    name: &str,
    kind: &str,
    allowed_hosts: &[String],
    value_env: Option<&str>,
) -> VaultCliResult {
    let principal = adapter_principal(adapter)?;
    validate_secret_name(name)?;
    validate_hosts(allowed_hosts)?;
    let secret_kind = secret_kind_from_arg(kind)?;
    let value = read_secret(value_env, "secret value")?;

    let store = open_vault(config_path)?;
    store.put(SecretEntry::new(
        principal.clone(),
        name,
        allowed_hosts.to_vec(),
        secret_kind.clone(),
        SecretValue::from_utf8(value.as_str().to_string()),
        None,
    ))?;

    Ok(json!({
        "stored": {
            "adapter": principal.to_string(),
            "name": name,
            "kind": secret_kind.kind_label(),
            "allowed_hosts": allowed_hosts,
        }
    }))
}

/// Seals one OAuth 2.0 credential into the vault.
///
/// The refresh token (and optional client secret) come from an environment variable or stdin.
/// The stored access token is empty and already expired, so the first request after startup
/// triggers a refresh through the shipped `HttpOAuthRefresher` and seals the rotated tokens.
#[allow(clippy::too_many_arguments)]
pub fn seal_oauth(
    config_path: &Path,
    adapter: &str,
    name: &str,
    token_url: &str,
    allowed_hosts: &[String],
    client_id: Option<&str>,
    client_secret_env: Option<&str>,
    refresh_token_env: Option<&str>,
) -> VaultCliResult {
    let principal = adapter_principal(adapter)?;
    validate_secret_name(name)?;
    validate_hosts(allowed_hosts)?;
    if !(token_url.starts_with("https://")
        || token_url.starts_with("http://127.0.0.1")
        || token_url.starts_with("http://[::1]")
        || token_url.starts_with("http://localhost"))
    {
        return Err("token_url must use https://, or a loopback http:// origin".into());
    }

    let refresh_token = read_secret(refresh_token_env, "refresh token")?;
    let client_secret = client_secret_env
        .map(|env| read_secret(Some(env), "client secret"))
        .transpose()?;

    let store = open_vault(config_path)?;
    let credential = OAuthCredential {
        token_auth: Default::default(),
        pkce_bootstrap: None,
        token_url: token_url.to_string(),
        client_id: client_id.unwrap_or_default().to_string(),
        client_secret: client_secret
            .map(|secret| SecretValue::from_utf8(secret.as_str().to_string())),
        // Empty and already expired: the first resolve refreshes before injecting anything.
        access_token: SecretValue::from_utf8(""),
        refresh_token: Some(SecretValue::from_utf8(refresh_token.as_str().to_string())),
        scopes: Vec::new(),
        allowed_hosts: allowed_hosts.to_vec(),
        expires_at: Some(Utc::now() - ChronoDuration::seconds(1)),
    };
    OAuthBroker::disabled(std::sync::Arc::new(store)).store_credential(
        principal.clone(),
        name,
        credential,
    )?;

    Ok(json!({
        "stored": {
            "adapter": principal.to_string(),
            "name": name,
            "kind": "oauth_token",
            "token_url": token_url,
            "allowed_hosts": allowed_hosts,
            "access_token": "refresh_on_first_use",
        }
    }))
}

/// The vault owner to save secret `name` under, for the configuration `config`.
///
/// When the configuration uses `secret://<name>`, the hub reads it as one owner (the device's
/// own name for an integration with one entry per device): that owner is used when `given` is
/// left out, and a `given` owner the hub would never read it as is refused with the right one.
/// A name the configuration does not use needs `given`.
pub fn owner_for(config: &DaemonConfig, name: &str, given: Option<&str>) -> Result<String, String> {
    let uses: Vec<crate::secret_uses::SecretUse> = crate::secret_uses::secret_uses(config)
        .into_iter()
        .filter(|wanted| wanted.name == name)
        .collect();
    let mut owners: Vec<&str> = uses.iter().map(|wanted| wanted.owner.as_str()).collect();
    owners.sort_unstable();
    owners.dedup();
    match (given.map(str::trim).filter(|given| !given.is_empty()), owners.as_slice()) {
        (Some(given), []) => Ok(given.to_string()),
        (Some(given), owners) if owners.contains(&given) => Ok(given.to_string()),
        (Some(given), owners) => {
            let wanted = &uses[0];
            Err(format!(
                "[{}] {} reads secret://{name} as {}, not {given}, so a secret saved for {given} \
                 would never be found. Fix: run it with --adapter {} (or leave --adapter out)",
                wanted.section,
                wanted.setting,
                owners.join(" and "),
                owners[0]
            ))
        }
        (None, [owner]) => Ok((*owner).to_string()),
        (None, []) => Err(format!(
            "the configuration does not use secret://{name} yet, so the hub cannot tell which \
             integration it is for. Fix: write secret://{name} in the integration's setting \
             first, or pass --adapter /adapters/<name>"
        )),
        (None, owners) => Err(format!(
            "secret://{name} is read by more than one integration ({}). Fix: pass --adapter with \
             one of them, and save it once for each",
            owners.join(", ")
        )),
    }
}

/// Lists sealed secret metadata only: never a value, a token or a client secret.
pub fn list(config_path: &Path) -> VaultCliResult {
    let store = open_vault(config_path)?;
    let mut secrets = Vec::new();
    for metadata in store.list_metadata(None)? {
        secrets.push(json!({
            "adapter": metadata.adapter_id.to_string(),
            "name": metadata.secret_name,
            "kind": metadata.kind.kind_label(),
        }));
    }
    Ok(json!({ "secrets": secrets }))
}

fn open_vault(config_path: &Path) -> Result<VaultStore, Box<dyn std::error::Error>> {
    let config = DaemonConfig::load(config_path)?;
    open_vault_for(&config)
}

/// Opens the vault a configuration describes, using its passphrase or the hub's key file.
pub fn open_vault_for(config: &DaemonConfig) -> Result<VaultStore, Box<dyn std::error::Error>> {
    let section = config
        .vault
        .as_ref()
        .filter(|section| section.enabled)
        .ok_or("the vault is turned off. Fix: set enabled = true under [vault]")?;
    let passphrase = crate::access::vault_passphrase(config)?;
    crate::access::open_vault(config, section, &passphrase).map_err(Into::into)
}

fn adapter_principal(adapter: &str) -> Result<PrincipalId, Box<dyn std::error::Error>> {
    PrincipalId::new(adapter).map_err(Into::into)
}

fn validate_secret_name(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    if is_valid_secret_name(name) {
        Ok(())
    } else {
        Err(format!(
            "--name '{name}' is not a valid bare vault secret name; \
             a handle like secret://adapters/aladdin/oauth resolves to an invalid name, \
             so pass the bare name used after secret:// (for example aladdin_oauth)"
        )
        .into())
    }
}

fn validate_hosts(hosts: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if hosts.is_empty() {
        return Err("at least one --allowed-host is required".into());
    }
    if hosts.iter().any(|host| host.trim().is_empty()) {
        return Err("--allowed-host must not be empty".into());
    }
    Ok(())
}

fn secret_kind_from_arg(kind: &str) -> Result<SecretKind, Box<dyn std::error::Error>> {
    match kind {
        "api-key" => Ok(SecretKind::StaticToken),
        "bearer-token" => Ok(SecretKind::CloudToken),
        "password" => Ok(SecretKind::StaticToken),
        other => Err(format!(
            "unsupported --kind '{other}' (expected api-key, bearer-token or password)"
        )
        .into()),
    }
}

/// Reads a secret from `env_name`, or from stdin when no variable is named.
///
/// Only a trailing newline is removed; internal spaces are preserved. An empty value is
/// rejected instead of sealing a credential that could never work.
fn read_secret(
    env_name: Option<&str>,
    label: &str,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let mut value = match env_name {
        Some(name) => Zeroizing::new(std::env::var(name).map_err(|_| {
            format!("environment variable {name} is not set (refusing to read {label} from a flag)")
        })?),
        None => {
            let mut buffer = Zeroizing::new(String::new());
            std::io::stdin().read_to_string(&mut buffer)?;
            buffer
        }
    };
    while value.ends_with(['\r', '\n']) {
        value.pop();
    }
    if value.is_empty() {
        return Err(format!("{label} is empty").into());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuya() -> DaemonConfig {
        DaemonConfig::from_toml_str_with_env(
            "[daemon]\ndata_dir = \"/srv/t\"\n[vault]\nenabled = true\n[tuya]\nenabled = true\n\
             [[tuya.devices]]\nname = \"fan\"\nowned_prefix = \"/tuya/fan\"\nhost = \"192.168.1.95\"\n\
             version = \"3.3\"\ndevice_id = \"bf0123456789abcdef\"\nsecret_handle = \"secret://tuya_fan_key\"\n\
             dp_map = '{\"bindings\": [{\"dp\": 1, \"surface\": \"switch\", \"channel\": 0}]}'\n\
             allowed_cidrs = [\"192.168.1.95/32\"]\n",
            |_| None,
        )
        .expect("valid")
    }

    #[test]
    fn a_device_key_is_saved_where_the_hub_reads_it() {
        let config = tuya();
        assert_eq!(owner_for(&config, "tuya_fan_key", None).as_deref(), Ok("/adapters/fan"));
        assert_eq!(
            owner_for(&config, "tuya_fan_key", Some("/adapters/fan")).as_deref(),
            Ok("/adapters/fan")
        );
        let wrong = owner_for(&config, "tuya_fan_key", Some("/adapters/tuya")).expect_err("refused");
        assert!(wrong.contains("--adapter /adapters/fan"), "{wrong}");
        assert_eq!(owner_for(&config, "other", Some("/adapters/x")).as_deref(), Ok("/adapters/x"));
        let unknown = owner_for(&config, "other", None).expect_err("needs --adapter");
        assert!(unknown.contains("Fix:"), "{unknown}");
    }
}
