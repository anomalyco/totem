//! Adding, changing and removing a plugin from the app, through the same routes and the same
//! generic form as every built-in integration.
//!
//! The form is checked against the plugin's derived fields; each secret is sealed in the vault
//! under `/adapters/<id>`, bound to the cloud's host or to the addresses typed in the form, and
//! only its name is kept beside the settings. The plugin then runs under the hub's supervision
//! like any integration, and reports on the same status board.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};
use totem_protocol::{
    AddIntegrationRequest, ChangeIntegrationRequest, IntegrationChangeResponse,
    IntegrationSettings, RemovedIntegrationResponse, SecretState, SettingsSource,
};
use totem_server::{AdminError, AdminResult};

use super::{check_form, secret_hosts, FormProblem, Installed, PluginSettings};
use crate::integrations::{IntegrationState, IntegrationStatus};
use crate::runtime::IntegrationRuntime;

/// How long an add or change waits for the plugin's first start attempt.
const FIRST_STATUS_WAIT: Duration = Duration::from_secs(10);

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
        "The hub's vault is turned off, so it can't keep this password or key. Turn on [vault] in totem.toml, then restart the hub.",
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
    status.name = installed.derived.name.clone();
    status
}

fn principal(installed: &Installed) -> totem_core::PrincipalId {
    installed.derived.principal()
}

fn seal(
    vault: &VaultStore,
    installed: &Installed,
    key: &str,
    value: &str,
    hosts: &[String],
) -> AdminResult<()> {
    vault
        .put(SecretEntry::new(
            principal(installed),
            key,
            hosts.to_vec(),
            SecretKind::StaticToken,
            SecretValue::from_utf8(value),
            None,
        ))
        .map_err(not_kept)
}

/// Binds each secret already sealed to the addresses the settings name now.
fn rebind(
    vault: &VaultStore,
    installed: &Installed,
    keys: &[String],
    hosts: &[String],
) -> AdminResult<()> {
    for key in keys {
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
    for key in keys {
        if let Err(err) = vault.delete(&principal(installed), key) {
            tracing::warn!(
                "Could not delete a saved secret of {}: {err}",
                installed.derived.name
            );
        }
    }
}

async fn apply(
    runtime: &IntegrationRuntime,
    installed: &Installed,
    settings: &PluginSettings,
) -> AdminResult<IntegrationChangeResponse> {
    let id = installed.id;
    runtime
        .plugins()
        .keep_settings(id, settings)
        .map_err(not_kept)?;
    runtime.stop(id).await;
    runtime.retire_things(id);
    let status = if settings.enabled {
        runtime.spawn(id);
        runtime.first_status(id, FIRST_STATUS_WAIT).await
    } else {
        runtime.set_status(id, IntegrationState::Stopped, None);
        runtime.first_status(id, Duration::ZERO).await
    }
    .unwrap_or_else(|| IntegrationStatus::starting(id, crate::supervise::now_ms()));
    tracing::info!(
        "the plugin {} was {} from the app or the totem command",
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
        kept: None,
    })
}

/// Adds the plugin with the form's values.
pub(crate) async fn add(
    runtime: &IntegrationRuntime,
    installed: &Installed,
    request: AddIntegrationRequest,
    watch: bool,
) -> AdminResult<IntegrationChangeResponse> {
    if runtime.plugins().settings(installed.id).is_some() {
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
    let checked = check_form(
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
    let hosts = secret_hosts(derived, &checked.values);
    let mut sealed = Vec::new();
    for (key, value) in &checked.secrets {
        let store = vault.as_ref().ok_or_else(vault_off)?;
        if let Err(problem) = seal(store, installed, key, value, &hosts) {
            forget_secrets(vault.as_ref(), installed, &sealed);
            return Err(problem);
        }
        sealed.push(key.clone());
    }
    let settings = PluginSettings {
        enabled: true,
        values: checked.values,
        secrets: sealed.clone(),
    };
    let result = apply(runtime, installed, &settings).await;
    if result.is_err() {
        forget_secrets(vault.as_ref(), installed, &sealed);
        let _ = runtime.plugins().forget(installed.id);
    }
    result
}

/// Changes the plugin's settings, turns it on or off, or forgets saved secrets.
pub(crate) async fn change(
    runtime: &IntegrationRuntime,
    installed: &Installed,
    request: ChangeIntegrationRequest,
    watch: bool,
) -> AdminResult<IntegrationChangeResponse> {
    let saved = runtime
        .plugins()
        .settings(installed.id)
        .ok_or_else(|| not_added(installed))?;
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
    let checked =
        check_form(&installed.derived, &submitted, &saved.values, &kept).map_err(form_error)?;
    let vault = runtime.vault().cloned();
    if !checked.secrets.is_empty() && vault.is_none() {
        return Err(vault_off());
    }
    let hosts = secret_hosts(&installed.derived, &checked.values);
    let mut secrets: BTreeSet<String> = kept;
    if let Some(store) = vault.as_ref() {
        let unchanged: Vec<String> = secrets
            .iter()
            .filter(|k| !checked.secrets.contains_key(*k))
            .cloned()
            .collect();
        rebind(store, installed, &unchanged, &hosts)?;
        for (key, value) in &checked.secrets {
            seal(store, installed, key, value, &hosts)?;
            secrets.insert(key.clone());
        }
    }
    forget_secrets(vault.as_ref(), installed, &request.clear_secrets);
    let settings = PluginSettings {
        enabled,
        values: checked.values,
        secrets: secrets.into_iter().collect(),
    };
    apply(runtime, installed, &settings).await
}

/// Removes the plugin's settings, secrets and devices. Its folder stays installed.
pub(crate) async fn remove(
    runtime: &IntegrationRuntime,
    installed: &Installed,
    rooms: Option<&totem_server::RoomsActor>,
) -> AdminResult<RemovedIntegrationResponse> {
    let saved = runtime
        .plugins()
        .settings(installed.id)
        .ok_or_else(|| not_added(installed))?;
    runtime.unmount_things(installed.id, rooms).await;
    runtime.plugins().forget(installed.id).map_err(not_kept)?;
    forget_secrets(runtime.vault(), installed, &saved.secrets);
    runtime.forget(installed.id).await;
    tracing::info!(
        "the plugin {} was removed from the app or the totem command",
        installed.derived.name
    );
    Ok(RemovedIntegrationResponse {
        id: installed.id.to_string(),
        removed: true,
    })
}

/// What the app shows in the plugin's settings: the values, and which secrets are saved.
pub(crate) fn settings(
    runtime: &IntegrationRuntime,
    installed: &Installed,
) -> AdminResult<IntegrationSettings> {
    let saved = runtime
        .plugins()
        .settings(installed.id)
        .ok_or_else(|| not_added(installed))?;
    let secrets = installed
        .derived
        .secret_fields
        .iter()
        .map(|key| {
            let usable = saved.secrets.contains(key)
                && runtime.vault().is_none_or(|vault| {
                    vault
                        .get(&principal(installed), key)
                        .is_ok_and(|e| e.is_some())
                });
            (key.clone(), SecretState { saved: usable })
        })
        .collect();
    Ok(IntegrationSettings {
        id: installed.id.to_string(),
        source: SettingsSource::App,
        enabled: saved.enabled,
        values: saved.values,
        secrets,
    })
}

/// Starts every plugin added from the app and turned on, at hub start; one that controls
/// devices waits while the hub only watches.
pub(crate) fn start_saved(runtime: &IntegrationRuntime, watch: bool) {
    for installed in runtime.plugins().all() {
        let Some(settings) = runtime.plugins().settings(installed.id) else {
            continue;
        };
        if !settings.enabled {
            runtime.set_status(installed.id, IntegrationState::Stopped, None);
        } else if watch && installed.derived.controls_devices {
            runtime.set_status(
                installed.id,
                IntegrationState::Stopped,
                Some(crate::catalog::WATCH_ONLY_MESSAGE.to_string()),
            );
        } else {
            runtime.spawn(installed.id);
        }
    }
}
