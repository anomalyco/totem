//! Adding, changing and removing a plugin from the app, through the same routes and the same
//! generic form as every built-in integration.
//!
//! The form is checked against the plugin's derived fields; each secret is sealed in the vault
//! under `/adapters/<id>`, bound to the cloud's host or to the addresses typed in the form, and
//! only its name is kept beside the settings. The plugin then runs under the hub's supervision
//! like any integration, and reports on the same status board.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use wrath_adapter_vault::{
    OAuthBroker, OAuthCredential, PkceBootstrap, SecretEntry, SecretKind, SecretValue, VaultStore,
};
use wrath_plugin_host::manifest::{ClientId, OAuthPlan, OAUTH_ACCESS};
use wrath_protocol::{
    AddIntegrationRequest, ChangeIntegrationRequest, IntegrationChangeResponse,
    IntegrationSettings, RemovedIntegrationResponse, SecretState, SettingsSource,
};
use wrath_server::{AdminError, AdminResult};

use super::{check_form, digest, secret_hosts, FormProblem, Installed, PluginSettings};
use crate::admin::Books;
use crate::driver::{IntegrationDriver, IntegrationRegistry};
use crate::integrations::{IntegrationState, IntegrationStatus};
use crate::runtime::IntegrationRuntime;

/// How long an add or change waits for the plugin's first start attempt.
const FIRST_STATUS_WAIT: Duration = Duration::from_secs(10);

async fn pin(
    installed: &Installed,
    checked: &mut super::Checked,
    saved: Option<&PluginSettings>,
    learner: &dyn crate::cert_pin::CertificateLearner,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> AdminResult<()> {
    if !matches!(installed.program, super::Program::Script(_))
        || !matches!(installed.id(), "unifi" | "bambu")
    {
        return Ok(());
    }
    let failed = || {
        AdminError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "device_unreachable",
            "The hub could not save the device certificate. Check the address and try again.",
        )
    };
    let ranges = &installed.derived.lan_cidrs;
    let previous = saved
        .map(|s| serde_json::Value::Object(s.values.clone()))
        .unwrap_or_default();
    let values = serde_json::Value::Object(checked.values.clone());
    let mut pins = serde_json::json!({});
    let learn = async {
        if installed.id() == "unifi" {
            let host = values["host"].as_str().ok_or_else(failed)?;
            let port = values["port"].as_u64().unwrap_or(443) as u16;
            let same = previous["host"] == host && previous["port"] == values["port"];
            let pem = if let Some(pem) = previous["pins"]["pinned_ca_pem"].as_str().filter(|_| same)
            {
                pem.to_owned()
            } else {
                learner
                    .learn_pem(host, port, ranges)
                    .await
                    .map_err(|_| failed())?
            };
            pins["pinned_ca_pem"] = pem.into();
        } else {
            for row in values["devices"].as_array().ok_or_else(failed)? {
                let key = digest::key(row, "access_code").ok_or_else(failed)?;
                let host = row["host"].as_str().ok_or_else(failed)?;
                let port = row["port"].as_u64().unwrap_or(8883) as u16;
                let same = previous["devices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|r| {
                        r["host"] == host
                            && r["port"] == row["port"]
                            && r["serial"] == row["serial"]
                            && digest::key(r, "access_code").as_ref() == Some(&key)
                    });
                let pin = if let Some(pin) = previous["pins"][&key]["pinned_cert_sha256"]
                    .as_str()
                    .filter(|_| same)
                {
                    pin.to_owned()
                } else {
                    learner.learn(host,port,&crate::catalog::pinned_cidrs(host,ranges)).await.map_err(|_| AdminError::new(StatusCode::UNPROCESSABLE_ENTITY,"device_unreachable",format!("The hub could not reach the printer at {host} to save its certificate.")))?
                };
                pins[key] = serde_json::json!({"pinned_cert_sha256":pin});
            }
        }
        checked.values.insert("pins".into(), pins);
        Ok(())
    };
    tokio::select! {biased; _=stop.changed()=>Err(not_kept("Hub stopping")),r=learn=>r}
}

fn form_error(problem: FormProblem) -> AdminError {
    AdminError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_field",
        problem.message,
    )
    .with_field(problem.field)
}

fn not_added(installed: &Installed) -> AdminError {
    AdminError::new(
        StatusCode::NOT_FOUND,
        "unknown_integration",
        format!("{} is not added to this hub.", installed.derived.name),
    )
}

fn vault_off() -> AdminError {
    AdminError::new(
        StatusCode::CONFLICT,
        "vault_off",
        "The hub's vault is turned off, so it can't keep this password or key. Turn on [vault] in wrath.toml, then restart the hub.",
    )
}

fn watch_only() -> AdminError {
    AdminError::new(
        StatusCode::CONFLICT,
        "watch_only",
        crate::catalog::WATCH_ONLY_MESSAGE,
    )
}

fn not_kept(detail: impl std::fmt::Display) -> AdminError {
    tracing::error!(error = %detail, "a plugin's settings could not be kept");
    AdminError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "not_kept",
        "The hub could not keep those settings in its data folder, so nothing was changed. Check the hub's log.",
    )
}

fn named(installed: &Installed, mut status: IntegrationStatus) -> IntegrationStatus {
    status.name = crate::catalog::picker_name(installed.id(), &installed.derived.name).to_owned();
    status
}

fn principal(installed: &Installed) -> wrath_core::PrincipalId {
    installed.derived.principal()
}

fn location(installed: &Installed, key: &str) -> (wrath_core::PrincipalId, String) {
    if matches!(installed.program, super::Program::Script(_))
        && super::local::supported(installed.id())
    {
        let id = installed.id();
        let principal = super::local::owner(id, &PluginSettings::default(), key);
        return (
            wrath_core::PrincipalId::new(principal).expect("validated device name"),
            super::local::vault_name(id, key),
        );
    }
    (principal(installed), key.to_string())
}

fn is_oauth_input(installed: &Installed, key: &str) -> bool {
    installed
        .derived
        .http
        .oauth
        .as_ref()
        .is_some_and(|p| p.uses_secret(key))
}

fn seal(
    vault: &VaultStore,
    installed: &Installed,
    key: &str,
    value: &str,
    kind: SecretKind,
    hosts: &[String],
) -> AdminResult<()> {
    if is_oauth_input(installed, key) {
        return Ok(());
    }
    let (owner, name) = location(installed, key);
    vault
        .put(SecretEntry::new(
            owner,
            name,
            hosts.to_vec(),
            kind,
            SecretValue::from_utf8(value),
            None,
        ))
        .map_err(not_kept)
}

/// Only the bundle holds OAuth inputs. In particular the initial refresh token is never
/// stored under a second, injectable handle or replayed after the provider rotates it: what
/// the form leaves out is taken from the grant as it is sealed at that moment, in one step
/// with sealing the result.
fn seal_oauth(
    store: &Arc<VaultStore>,
    installed: &Installed,
    plan: &OAuthPlan,
    settings: &PluginSettings,
    submitted: &BTreeMap<String, String>,
) -> AdminResult<()> {
    let hosts = secret_hosts(&installed.derived, &settings.values);
    let text = |key: &str| {
        settings
            .values
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let secret = |key: &str, kept: Option<&SecretValue>| {
        submitted
            .get(key)
            .map(SecretValue::from_utf8)
            .or_else(|| kept.cloned())
            .ok_or_else(|| {
                form_error(FormProblem {
                    field: key.into(),
                    message: "Enter this value again to connect to the service.".into(),
                })
            })
    };
    let credential = |saved: Option<OAuthCredential>| {
        let previous = saved
            .as_ref()
            .filter(|old| super::same_service(installed, plan, old, &hosts));
        let client_id = match &plan.client_id {
            Some(ClientId::Field(key)) => text(key),
            Some(ClientId::Literal(id)) => id.clone(),
            None => String::new(),
        };
        let client_secret = plan
            .client_secret
            .as_deref()
            .map(|key| secret(key, previous.and_then(|p| p.client_secret.as_ref())))
            .transpose()?;
        let pkce_bootstrap = match &plan.bootstrap {
            Some(p) => Some(PkceBootstrap {
                auth_code_url: p.auth_code_url.clone(),
                redirect_uri: p.redirect_uri.clone(),
                username: text(&p.username),
                password: secret(
                    &p.password,
                    previous
                        .and_then(|c| c.pkce_bootstrap.as_ref())
                        .map(|b| &b.password),
                )?,
            }),
            None => None,
        };
        let refresh_token = match &plan.refresh_token {
            Some(key) if settings.secrets.contains(key) => Some(secret(
                key,
                previous.and_then(|p| p.refresh_token.as_ref()),
            )?),
            _ => None,
        };
        Ok(OAuthCredential {
            token_url: plan.token_url.clone(),
            token_auth: plan.token_auth,
            client_id,
            client_secret,
            pkce_bootstrap,
            access_token: SecretValue::new(Vec::new()),
            refresh_token,
            scopes: Vec::new(),
            allowed_hosts: hosts.clone(),
            expires_at: None,
        })
    };
    OAuthBroker::disabled(Arc::clone(store))
        .edit(&principal(installed), OAUTH_ACCESS, credential)
        .map_err(not_kept)?
}

/// Binds each secret already sealed to the addresses the settings name now.
fn rebind(
    vault: &VaultStore,
    installed: &Installed,
    keys: &[String],
    hosts: &[String],
) -> AdminResult<()> {
    for key in keys {
        if is_oauth_input(installed, key) {
            continue;
        }
        if let Ok(Some(mut entry)) = vault.get(&principal(installed), key) {
            if entry.metadata.allowed_hosts != hosts {
                entry.metadata.allowed_hosts = hosts.to_vec();
                vault.put(entry).map_err(not_kept)?;
            }
        }
    }
    Ok(())
}

fn forget_secrets(vault: Option<&Arc<VaultStore>>, installed: &Installed, keys: &[String]) {
    let Some(vault) = vault else { return };
    if installed.derived.http.oauth.is_some() {
        let broker = OAuthBroker::disabled(Arc::clone(vault));
        if let Err(err) = broker.revoke(&principal(installed), OAUTH_ACCESS) {
            tracing::warn!(
                "Could not delete the saved sign-in for {}: {err}",
                installed.derived.name
            );
        }
    }
    for key in keys {
        let (owner, name) = location(installed, key);
        if let Err(err) = vault.delete(&owner, &name) {
            tracing::warn!(
                "Could not delete a saved secret of {}: {err}",
                installed.derived.name
            );
        }
    }
}

fn saved_settings(
    runtime: &IntegrationRuntime,
    installed: &Installed,
) -> AdminResult<PluginSettings> {
    let config = runtime.config();
    let section = config
        .integrations
        .get(installed.id())
        .ok_or_else(|| not_added(installed))?;
    installed.validate(section).map_err(|problem| {
        AdminError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_field", problem)
    })
}

async fn apply(
    runtime: &IntegrationRuntime,
    books: &mut Books,
    installed: &Arc<Installed>,
    settings: &PluginSettings,
    submitted: &BTreeMap<String, String>,
) -> AdminResult<IntegrationChangeResponse> {
    let id = installed.id();
    if let Some(plan) = &installed.derived.http.oauth {
        let previous = saved_settings(runtime, installed).ok();
        let store = runtime.vault().ok_or_else(vault_off)?;
        let changed = previous.as_ref().is_none_or(|old| {
            installed.derived.fields.iter().any(|field| {
                let key = &field.key;
                (plan.uses_secret(key)
                    && old.secrets.contains(key) != settings.secrets.contains(key))
                    || (plan.requires(key) && old.values.get(key) != settings.values.get(key))
            })
        }) || submitted.keys().any(|key| plan.uses_secret(key));
        if changed {
            runtime.stop(id).await;
            if let Err(error) = seal_oauth(store, installed, plan, settings, submitted) {
                if previous.is_some_and(|s| s.enabled) {
                    runtime.spawn(id);
                }
                return Err(error);
            }
        }
    }
    let mut config = (*runtime.config()).clone();
    let mut section = settings.section();
    if super::local::reservation(installed).is_some() {
        for key in &settings.secrets {
            let (_, name) = location(installed, key);
            section
                .fields
                .insert(key.clone(), format!("secret://{name}").into());
        }
    }
    let names = books
        .managed
        .get(id)
        .map(|entry| entry.names.clone())
        .unwrap_or_default();
    let contents = section.render(id, &names).map_err(not_kept)?;
    let kept = books
        .known
        .write_file(&config.daemon.data_dir, id, &contents)
        .map_err(not_kept)?
        .map(|copy| {
            wrath_adapter_config::kept::kept_sentence(
                &crate::managed::managed_file(&config.daemon.data_dir, id)
                    .display()
                    .to_string(),
                &copy.display().to_string(),
            )
        });
    config.integrations.insert(id.into(), section);
    books.managed.insert(
        id.into(),
        crate::managed::ManagedEntry {
            enabled: settings.enabled,
            problem: None,
            names,
        },
    );
    runtime.stop(id).await;
    runtime.retire_things(id);
    runtime.swap_config(config).await;
    let status = if settings.enabled {
        runtime.spawn(id);
        runtime.first_status(id, FIRST_STATUS_WAIT).await
    } else {
        runtime.set_status(id, IntegrationState::Stopped, None);
        runtime.first_status(id, Duration::ZERO).await
    }
    .unwrap_or_else(|| IntegrationStatus::starting(id, crate::supervise::now_ms()));
    tracing::info!(
        "the plugin {} was {} from the app or the wrath command",
        installed.derived.name,
        if settings.enabled {
            "set up"
        } else {
            "turned off"
        }
    );
    Ok(IntegrationChangeResponse {
        integration: crate::admin::to_wire(&named(installed, status)),
        source: SettingsSource::App,
        kept,
    })
}

/// Adds the plugin with the form's values.
pub(crate) async fn add(
    runtime: &IntegrationRuntime,
    books: &mut Books,
    installed: &Arc<Installed>,
    request: AddIntegrationRequest,
    watch: bool,
    learner: &dyn crate::cert_pin::CertificateLearner,
    stop: tokio::sync::watch::Receiver<bool>,
) -> AdminResult<IntegrationChangeResponse> {
    if runtime.config().integrations.contains_key(installed.id())
        || books.managed.contains_key(installed.id())
    {
        return Err(AdminError::new(
            StatusCode::CONFLICT,
            "already_added",
            format!(
                "{} is already added. Change it from its settings.",
                installed.derived.name
            ),
        ));
    }
    if watch && installed.derived.controls_devices {
        return Err(watch_only());
    }
    let derived = &installed.derived;
    let mut checked = check_form(
        derived,
        &request.values,
        &serde_json::Map::new(),
        &BTreeSet::new(),
    )
    .map_err(form_error)?;
    let vault = runtime.vault().cloned();
    if !checked.secrets.is_empty() && vault.is_none() {
        return Err(vault_off());
    }
    pin(installed, &mut checked, None, learner, stop).await?;
    let hosts = secret_hosts(derived, &checked.values);
    let mut sealed = Vec::new();
    for (key, value) in &checked.secrets {
        let store = vault.as_ref().ok_or_else(vault_off)?;
        let bound = digest::host(&checked.values, key).map(|host| vec![host]);
        if let Err(problem) = seal(
            store,
            installed,
            key,
            value,
            digest::secret_kind(&checked.values, key),
            bound.as_deref().unwrap_or(&hosts),
        ) {
            forget_secrets(vault.as_ref(), installed, &sealed);
            return Err(problem);
        }
        sealed.push(key.clone());
    }
    let settings = PluginSettings {
        enabled: true,
        values: checked.values,
        secrets: sealed.clone(),
        ..Default::default()
    };
    let result = apply(runtime, books, installed, &settings, &checked.secrets).await;
    if result.is_err() {
        forget_secrets(vault.as_ref(), installed, &sealed);
    }
    result
}

/// Changes the plugin's settings, turns it on or off, or forgets saved secrets.
pub(crate) async fn change(
    runtime: &IntegrationRuntime,
    books: &mut Books,
    installed: &Arc<Installed>,
    request: ChangeIntegrationRequest,
    watch: bool,
    learner: &dyn crate::cert_pin::CertificateLearner,
    stop: tokio::sync::watch::Receiver<bool>,
) -> AdminResult<IntegrationChangeResponse> {
    let saved = saved_settings(runtime, installed)?;
    let enabled = request.enabled.unwrap_or(saved.enabled);
    if enabled && watch && installed.derived.controls_devices {
        return Err(watch_only());
    }
    for key in &request.clear_secrets {
        if !saved.secrets.contains(key) {
            return Err(AdminError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_field",
                "Nothing is saved there. The settings list each saved password and key.",
            )
            .with_field(key.clone()));
        }
    }
    let kept: BTreeSet<String> = saved
        .secrets
        .iter()
        .filter(|k| !request.clear_secrets.contains(k))
        .cloned()
        .collect();
    let submitted = request.values.unwrap_or_default();
    let mut checked =
        check_form(&installed.derived, &submitted, &saved.values, &kept).map_err(form_error)?;
    let vault = runtime.vault().cloned();
    if !checked.secrets.is_empty() && vault.is_none() {
        return Err(vault_off());
    }
    pin(installed, &mut checked, Some(&saved), learner, stop).await?;
    let hosts = secret_hosts(&installed.derived, &checked.values);
    let mut secrets: BTreeSet<String> = kept;
    let mut retired = Vec::new();
    if installed.id() == "frigate" {
        let keys: BTreeSet<_> = digest::keys(&installed.derived, &checked.values).collect();
        retired = secrets.difference(&keys).cloned().collect();
        secrets.retain(|k| keys.contains(k));
    }
    if let Some(store) = vault.as_ref() {
        let unchanged: Vec<String> = secrets
            .iter()
            .filter(|k| !checked.secrets.contains_key(*k))
            .cloned()
            .collect();
        if digest::grouped(&installed.derived) {
            for key in unchanged {
                if digest::host(&saved.values, &key) != digest::host(&checked.values, &key) {
                    return Err(form_error(FormProblem {
                        field: key,
                        message: "Enter the password again for the new address.".into(),
                    }));
                }
            }
        } else {
            if installed.id() == "unifi"
                && !unchanged.is_empty()
                && saved.values.get("host") != checked.values.get("host")
            {
                return Err(form_error(FormProblem {
                    field: "api_key".into(),
                    message: "Enter the API key again for this console.".into(),
                }));
            }
            if !matches!(installed.id(), "calendar" | "media" | "unifi") {
                rebind(store, installed, &unchanged, &hosts)?;
            }
        }
        for (key, value) in &checked.secrets {
            let bound = digest::host(&checked.values, key).map(|host| vec![host]);
            seal(
                store,
                installed,
                key,
                value,
                digest::secret_kind(&checked.values, key),
                bound.as_deref().unwrap_or(&hosts),
            )?;
            secrets.insert(key.clone());
        }
        for key in &request.clear_secrets {
            if !secrets.contains(key)
                && !is_oauth_input(installed, key)
                && !saved.legacy_names.contains_key(key)
            {
                let (owner, name) = location(installed, key);
                store.delete(&owner, &name).map_err(not_kept)?;
            }
        }
    }
    let settings = PluginSettings {
        enabled,
        values: checked.values,
        legacy_names: saved
            .legacy_names
            .into_iter()
            .filter(|(k, _)| secrets.contains(k) && !checked.secrets.contains_key(k))
            .collect(),
        secrets: secrets.into_iter().collect(),
    };
    let response = apply(runtime, books, installed, &settings, &checked.secrets).await?;
    if !retired.is_empty() {
        forget_secrets(vault.as_ref(), installed, &retired);
    }
    Ok(response)
}

/// Removes the plugin's settings, secrets and devices. Its folder stays installed.
pub(crate) async fn remove(
    runtime: &IntegrationRuntime,
    books: &mut Books,
    installed: &Installed,
    rooms: Option<&wrath_server::RoomsActor>,
) -> AdminResult<RemovedIntegrationResponse> {
    let saved = saved_settings(runtime, installed)?;
    runtime.unmount_things(installed.id(), rooms).await;
    let mut config = (*runtime.config()).clone();
    let data_dir = &config.daemon.data_dir;
    for file in [
        data_dir
            .join(super::SETTINGS_DIR)
            .join(format!("{}.json", installed.id())),
        super::state_file(data_dir, installed.id()),
    ] {
        match std::fs::remove_file(file) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(not_kept(err)),
            _ => {}
        }
    }
    books
        .known
        .remove_file(data_dir, installed.id())
        .map_err(not_kept)?;
    books.managed.remove(installed.id());
    config.integrations.remove(installed.id());
    config.typed_names.remove(installed.id());
    runtime.swap_config(config).await;
    let owned: Vec<_> = saved
        .secrets
        .into_iter()
        .filter(|k| !saved.legacy_names.contains_key(k))
        .collect();
    forget_secrets(runtime.vault(), installed, &owned);
    runtime.forget(installed.id()).await;
    tracing::info!(
        "the plugin {} was removed from the app or the wrath command",
        installed.derived.name
    );
    Ok(RemovedIntegrationResponse {
        id: installed.id().to_string(),
        removed: true,
    })
}

/// What the app shows in the plugin's settings: the values, and which secrets are saved.
pub(crate) fn settings(
    runtime: &IntegrationRuntime,
    installed: &Installed,
    source: SettingsSource,
) -> AdminResult<IntegrationSettings> {
    let saved = saved_settings(runtime, installed)?;
    let keys = if digest::grouped(&installed.derived) {
        digest::keys(&installed.derived, &saved.values).collect()
    } else {
        installed.derived.secret_fields.clone()
    };
    let mut secrets: BTreeMap<String, SecretState> = keys
        .iter()
        .map(|key| {
            let (mut owner, name) = location(installed, key);
            if saved.legacy_names.contains_key(key) {
                owner =
                    wrath_core::PrincipalId::new(super::local::owner(installed.id(), &saved, key))
                        .expect("validated principal");
            }
            let handle = if is_oauth_input(installed, key) {
                OAUTH_ACCESS
            } else {
                saved
                    .legacy_names
                    .get(key)
                    .map_or(name.as_str(), String::as_str)
            };
            let usable = saved.secrets.contains(key)
                && runtime
                    .vault()
                    .is_some_and(|vault| vault.get(&owner, handle).is_ok_and(|e| e.is_some()));
            (key.clone(), SecretState { saved: usable })
        })
        .collect();
    if matches!(installed.id(), "frigate" | "ev") {
        for key in keys {
            if let Some(prefix) = key.strip_suffix(".password") {
                let saved = secrets[&key].saved;
                secrets.insert(format!("{prefix}.username"), SecretState { saved });
            }
        }
    }
    let mut values = saved.values;
    if super::local::reservation(installed).is_some() {
        values.remove("pins");
        values.remove("allowed_cidrs");
        if digest::grouped(&installed.derived) {
            for row in values
                .get_mut("devices")
                .and_then(serde_json::Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                if let Some(id) = row["name"].as_str().and_then(crate::catalog::slug) {
                    row["id"] = id.into();
                }
            }
        }
    }
    Ok(IntegrationSettings {
        id: installed.id().to_string(),
        source,
        enabled: saved.enabled,
        values,
        secrets,
    })
}

/// Starts every configured driver that is turned on. An integration that controls
/// devices waits while the hub only watches.
pub(crate) fn start_saved(runtime: &IntegrationRuntime, watch: bool) {
    let config = runtime.config();
    let registry = IntegrationRegistry::new(runtime.plugins());
    for (key, settings) in &config.integrations {
        let Some(installed) = registry.get(key) else {
            runtime.set_status(
                key,
                IntegrationState::Failed,
                Some(format!("Install {key} again or check its folder.")),
            );
            continue;
        };
        let id = installed.id();
        if !settings.enabled {
            runtime.set_status(id, IntegrationState::Stopped, None);
        } else if let Err(problem) = installed.validate(settings) {
            runtime.set_status(id, IntegrationState::Failed, Some(problem));
        } else if watch && installed.spec().controls_devices {
            runtime.set_status(
                id,
                IntegrationState::Stopped,
                Some(crate::catalog::WATCH_ONLY_MESSAGE.to_string()),
            );
        } else {
            runtime.spawn(id);
        }
    }
}
