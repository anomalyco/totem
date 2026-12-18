//! Adding, changing and removing a plugin from the app, through the same routes and the same
//! generic form as every built-in integration.
//!
//! The form is checked against the plugin's derived fields; each secret is sealed in the vault
//! under `/adapters/<id>`, bound to the cloud's host or to the addresses typed in the form, and
//! only its name is kept beside the settings. The plugin then runs under the hub's supervision
//! like any integration, and reports on the same status board.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use wrath_adapter_vault::{
    OAuthBroker, OAuthCredential, PkceBootstrap, SecretEntry, SecretKey, SecretValue,
};
use wrath_plugin_host::manifest::{ClientId, OAuthPlan, OAUTH_ACCESS};
use wrath_protocol::{
    AddIntegrationRequest, ChangeIntegrationRequest, IntegrationChangeResponse,
    IntegrationSettings, RemovedIntegrationResponse, SecretState, SettingsSource,
};
use wrath_server::{AdminError, AdminResult};

use super::{check_form, digest, secret_hosts, FormProblem, Installed, PluginSettings};
use crate::admin::{Books, VaultEdit};
use crate::driver::{IntegrationDriver, IntegrationRegistry};
use crate::integrations::{IntegrationPhase, IntegrationStatus};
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

/// Resolve the owner and handle together, including names retained from older settings.
fn location(installed: &Installed, settings: &PluginSettings, key: &str) -> AdminResult<SecretKey> {
    if is_oauth_input(installed, key) {
        return Ok(SecretKey::new(principal(installed), OAUTH_ACCESS));
    }
    let id = installed.id();
    if !settings.legacy_names.contains_key(key) && super::local::reservation(installed).is_none() {
        return Ok(SecretKey::new(principal(installed), key));
    }
    let owner = super::local::owner(id, settings, key);
    let name = settings
        .legacy_names
        .get(key)
        .cloned()
        .unwrap_or_else(|| super::local::vault_name(id, key));
    Ok(SecretKey::new(
        wrath_core::PrincipalId::new(owner).map_err(not_kept)?,
        name,
    ))
}

fn is_oauth_input(installed: &Installed, key: &str) -> bool {
    installed
        .derived
        .http
        .oauth
        .as_ref()
        .is_some_and(|p| p.uses_secret(key))
}

/// Only the bundle holds OAuth inputs. In particular the initial refresh token is never
/// stored under a second, injectable handle or replayed after the provider rotates it: what
/// the form leaves out is taken from the grant as it is sealed at that moment, in one step
/// with sealing the result.
fn seal_oauth(
    edit: &mut VaultEdit<'_>,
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
        let access_token = match &plan.access_token {
            Some(key) if settings.secrets.contains(key) || submitted.contains_key(key) => {
                secret(key, previous.map(|p| &p.access_token))?
            }
            _ => SecretValue::new(Vec::new()),
        };
        let now = chrono::Utc::now();
        let max_initial = now + chrono::Duration::hours(24);
        let expires_at = plan
            .access_token
            .as_deref()
            .and_then(|key| submitted.get(key))
            .and_then(|tok| wrath_adapter_vault::decode_jwt_expiry(tok))
            .map(|dt| dt.min(max_initial))
            .or_else(|| previous.and_then(|p| p.expires_at));
        edit.grant = Some((SecretKey::new(principal(installed), OAUTH_ACCESS), saved));
        Ok(OAuthCredential {
            token_url: plan.token_url.clone(),
            token_auth: plan.token_auth,
            client_id,
            client_secret,
            pkce_bootstrap,
            access_token,
            refresh_token,
            scopes: Vec::new(),
            allowed_hosts: hosts.clone(),
            expires_at,
        })
    };
    OAuthBroker::disabled(Arc::clone(edit.store))
        .edit(&principal(installed), OAUTH_ACCESS, credential)
        .map_err(not_kept)?
}

/// Only retire a slot once no field refers to it, even for shared legacy handles.
fn secret_keys(
    installed: &Installed,
    settings: &PluginSettings,
) -> AdminResult<BTreeSet<SecretKey>> {
    settings
        .secrets
        .iter()
        .filter(|key| !is_oauth_input(installed, key))
        .map(|key| location(installed, settings, key))
        .collect()
}

fn save_secrets(
    edit: &mut VaultEdit<'_>,
    installed: &Installed,
    previous: Option<&PluginSettings>,
    settings: &PluginSettings,
    submitted: &BTreeMap<String, String>,
) -> AdminResult<()> {
    let hosts = secret_hosts(&installed.derived, &settings.values);
    let rebind = !digest::grouped(&installed.derived)
        && !matches!(installed.id(), "calendar" | "media" | "unifi");
    for key in &settings.secrets {
        if is_oauth_input(installed, key) || (!submitted.contains_key(key) && !rebind) {
            continue;
        }
        let slot = location(installed, settings, key)?;
        let prior = edit
            .store
            .get(&slot.adapter_id, &slot.secret_name)
            .map_err(not_kept)?;
        let entry = if let Some(value) = submitted.get(key) {
            let bound = digest::host(&settings.values, key).map(|host| vec![host]);
            SecretEntry::new(
                slot.adapter_id,
                slot.secret_name,
                bound.unwrap_or_else(|| hosts.clone()),
                digest::secret_kind(&settings.values, key),
                SecretValue::from_utf8(value),
                None,
            )
        } else {
            let Some(old) = prior.as_ref() else { continue };
            if old.metadata.allowed_hosts == hosts {
                continue;
            }
            let mut entry = old.clone();
            entry.metadata.allowed_hosts = hosts.clone();
            entry
        };
        edit.put(entry, prior).map_err(not_kept)?;
    }
    if let Some(previous) = previous {
        let keep = secret_keys(installed, settings)?;
        for key in secret_keys(installed, previous)?.difference(&keep) {
            edit.delete(key.clone()).map_err(not_kept)?;
        }
    }
    Ok(())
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
    previous: Option<&PluginSettings>,
    settings: &PluginSettings,
    submitted: &BTreeMap<String, String>,
) -> AdminResult<IntegrationChangeResponse> {
    let id = installed.id();
    if runtime.vault().is_none() && installed.derived.http.oauth.is_some() {
        return Err(vault_off());
    }
    let mut config = (*runtime.config()).clone();
    let mut section = settings.section();
    if super::local::reservation(installed).is_some() {
        for key in &settings.secrets {
            let name = location(installed, settings, key)?.secret_name;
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
    let grant = installed.derived.http.oauth.as_ref().filter(|plan| {
        previous.is_none_or(|old| {
            installed.derived.fields.iter().any(|field| {
                let key = &field.key;
                (plan.uses_secret(key)
                    && old.secrets.contains(key) != settings.secrets.contains(key))
                    || (plan.requires(key) && old.values.get(key) != settings.values.get(key))
            })
        }) || submitted.keys().any(|key| plan.uses_secret(key))
    });
    if grant.is_some() {
        runtime.stop(id).await;
    }
    // No suspension between editing credentials and committing the file. On error the
    // guard restores the old settings before a stopped plugin can read them again.
    let mut save = || -> AdminResult<_> {
        let mut edit = runtime.vault().map(VaultEdit::new);
        if let Some(edit) = edit.as_mut() {
            save_secrets(edit, installed, previous, settings, submitted)?;
            if let Some(plan) = grant {
                seal_oauth(edit, installed, plan, settings, submitted)?;
            }
        }
        let kept = books
            .known
            .write_file(&config.daemon.data_dir, id, &contents)
            .map_err(not_kept)?;
        if let Some(edit) = edit {
            edit.commit();
        }
        Ok(kept)
    };
    let kept = save()
        .inspect_err(|_| {
            if grant.is_some() && previous.is_some_and(|old| old.enabled) {
                runtime.spawn(id);
            }
        })?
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
        runtime.set_status(id, IntegrationPhase::Stopped);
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
        integration: named(installed, status).into(),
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
    if !checked.secrets.is_empty() && runtime.vault().is_none() {
        return Err(vault_off());
    }
    pin(installed, &mut checked, None, learner, stop).await?;
    let settings = PluginSettings {
        enabled: true,
        values: checked.values,
        secrets: checked.secrets.keys().cloned().collect(),
        ..Default::default()
    };
    apply(runtime, books, installed, None, &settings, &checked.secrets).await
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
    if !checked.secrets.is_empty() && runtime.vault().is_none() {
        return Err(vault_off());
    }
    pin(installed, &mut checked, Some(&saved), learner, stop).await?;
    let mut secrets = kept;
    if installed.id() == "frigate" {
        let keys: BTreeSet<_> = digest::keys(&installed.derived, &checked.values).collect();
        secrets.retain(|k| keys.contains(k));
    }
    if runtime.vault().is_some() {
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
        } else if installed.id() == "unifi"
            && !unchanged.is_empty()
            && saved.values.get("host") != checked.values.get("host")
        {
            return Err(form_error(FormProblem {
                field: "api_key".into(),
                message: "Enter the API key again for this console.".into(),
            }));
        }
    }
    secrets.extend(checked.secrets.keys().cloned());
    let settings = PluginSettings {
        enabled,
        values: checked.values,
        legacy_names: saved
            .legacy_names
            .iter()
            .filter(|(k, _)| secrets.contains(*k) && !checked.secrets.contains_key(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        secrets: secrets.into_iter().collect(),
    };
    apply(
        runtime,
        books,
        installed,
        Some(&saved),
        &settings,
        &checked.secrets,
    )
    .await
}

/// Move auxiliary files aside until the hub has safely kept and removed the managed
/// file. A failed rename or a refused hand edit puts all earlier files back.
#[derive(Default)]
struct PendingRemoval(Vec<(PathBuf, PathBuf)>);

impl PendingRemoval {
    fn stage(&mut self, path: PathBuf) -> std::io::Result<()> {
        match path.symlink_metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
            Ok(meta) if meta.is_dir() => return Err(std::io::ErrorKind::IsADirectory.into()),
            Ok(_) => {}
        }
        let temporary = path.with_file_name(format!(".remove.{}", uuid::Uuid::now_v7()));
        std::fs::rename(&path, &temporary)?;
        self.0.push((path, temporary));
        Ok(())
    }

    fn commit(mut self) {
        for (_, temporary) in self.0.drain(..) {
            if let Err(error) = std::fs::remove_file(&temporary) {
                tracing::warn!(%error, file = %temporary.display(), "Could not discard a removed plugin file");
            }
        }
    }
}

impl Drop for PendingRemoval {
    fn drop(&mut self) {
        for (path, temporary) in self.0.drain(..).rev() {
            if let Err(error) = std::fs::rename(&temporary, &path) {
                tracing::error!(%error, file = %temporary.display(), "Could not restore a plugin file");
            }
        }
    }
}

/// Removes the plugin's settings, secrets and devices. Its folder stays installed.
pub(crate) async fn remove(
    runtime: &IntegrationRuntime,
    books: &mut Books,
    installed: &Installed,
    rooms: Option<&wrath_server::RoomsActor>,
) -> AdminResult<RemovedIntegrationResponse> {
    let saved = saved_settings(runtime, installed)?;
    let id = installed.id();
    let mut config = (*runtime.config()).clone();
    let data_dir = &config.daemon.data_dir;
    let mut edit = runtime.vault().map(VaultEdit::new);
    if let Some(edit) = edit.as_mut() {
        for key in secret_keys(installed, &saved)? {
            edit.delete(key).map_err(not_kept)?;
        }
    } else if !saved.secrets.is_empty() {
        return Err(vault_off());
    }
    let mut files = PendingRemoval::default();
    files
        .stage(
            data_dir
                .join(super::SETTINGS_DIR)
                .join(format!("{id}.json")),
        )
        .map_err(not_kept)?;
    let state = super::state_file(data_dir, id);
    files.stage(state.clone()).map_err(not_kept)?;
    books.known.remove_file(data_dir, id).map_err(not_kept)?;
    files.commit();
    if let Some(edit) = edit {
        edit.commit();
    }
    runtime.unmount_things(id, rooms).await;
    // A plugin can make one final state write while it is stopping.
    if let Err(error) = std::fs::remove_file(state) {
        if error.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(%error, id, "Could not discard the plugin's final state");
        }
    }
    if let Some(store) = runtime
        .vault()
        .filter(|_| installed.derived.http.oauth.is_some())
    {
        let broker = OAuthBroker::disabled(Arc::clone(store));
        if let Err(error) = broker.revoke(&principal(installed), OAUTH_ACCESS) {
            tracing::warn!(%error, id, "Could not delete the saved sign-in");
        }
    }
    books.managed.remove(id);
    config.integrations.remove(id);
    config.typed_names.remove(id);
    runtime.swap_config(config).await;
    runtime.forget(id).await;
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
            let slot = location(installed, &saved, key)?;
            let usable = saved.secrets.contains(key)
                && runtime.vault().is_some_and(|vault| {
                    vault
                        .get(&slot.adapter_id, &slot.secret_name)
                        .is_ok_and(|e| e.is_some())
                });
            Ok((key.clone(), SecretState { saved: usable }))
        })
        .collect::<AdminResult<_>>()?;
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
                IntegrationPhase::Failed {
                    message: format!("Install {key} again or check its folder."),
                },
            );
            continue;
        };
        let id = installed.id();
        if !settings.enabled {
            runtime.set_status(id, IntegrationPhase::Stopped);
        } else if let Err(problem) = installed.validate(settings) {
            runtime.set_status(id, IntegrationPhase::Failed { message: problem });
        } else if watch && installed.spec().controls_devices {
            runtime.set_status(id, IntegrationPhase::WatchOnly);
        } else {
            runtime.spawn(id);
        }
    }
}
