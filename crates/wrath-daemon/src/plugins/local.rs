//! Host-owned endpoints for the bundled LAN drivers. Each supervisor restart
//! gets a fresh session; credentials, addresses and TLS policy stay here.
mod events;
mod http;
mod streams;
mod tls;

use super::{digest, DriverSettings, PluginSettings, ScriptAdapter, ScriptPackage};
use crate::config::{self, ConfigError};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use wrath_adapter_vault::{EgressBroker, VaultStore};
use wrath_core::{Adapter, Path, PrincipalId};
use wrath_plugin_host::async_runtime::LocalSession;

const LOCAL: [&str; 5] = ["bambu", "ev", "frigate", "sonos", "unifi"];

pub(crate) fn supported(id: &str) -> bool {
    LOCAL.contains(&id)
}

pub(crate) fn reservation(plugin: &super::Installed) -> Option<&'static str> {
    if !matches!(plugin.program, super::Program::Script(_)) {
        return None;
    }
    LOCAL.into_iter().find(|id| *id == plugin.derived.id)
}

pub(super) fn check(
    id: &str,
    checked: &super::Checked,
    sealed: &std::collections::BTreeSet<String>,
) -> Result<(), super::FormProblem> {
    use super::problem;
    let values = Value::Object(checked.values.clone());
    // Migrated network restrictions are host-owned. Check edits before the
    // certificate learner or any other transport can contact a new address.
    let policies = network_policies(&values).map_err(|message| super::FormProblem {
        field: "allowed_cidrs".into(),
        message,
    })?;
    let valid_port = |item: &Value| {
        item.get("port")
            .is_none_or(|n| matches!(n.as_u64(), Some(80 | 443 | 1024..=65535)))
    };
    if !valid_port(&values) {
        return problem(
            "port",
            "Choose the normal device port or one from 1024 to 65535.",
        );
    }
    if id == "unifi" {
        if !allowed_host(policies.get(id), &values) {
            return problem("host", "Choose an address within the saved networks.");
        }
        if values["network"] == false && values["protect"] == false {
            return problem("network", "Choose network clients, cameras, or both.");
        }
        if values["site"]
            .as_str()
            .is_some_and(|s| !config::safe_id(s, 64, false))
        {
            return problem("site", "Enter a valid Network site.");
        }
        let mut people = HashSet::new();
        let mut addresses = HashSet::new();
        for p in values["tracked_clients"].as_array().into_iter().flatten() {
            let person = p["person"].as_str().unwrap_or_default();
            if !config::safe_id(person, 64, true)
                || !people.insert(person)
                || !config::wifi_mac(p["mac"].as_str().unwrap_or_default())
                    .is_ok_and(|addr| addresses.insert(addr))
            {
                return problem(
                    "tracked_clients",
                    "Give each phone a different person and a valid Wi-Fi address.",
                );
            }
        }
    }
    if id == "sonos" && values["subscribe_events"] == true && !values["callback_host"].is_string() {
        return problem(
            "callback_host",
            "Enter the address speakers can use to reach the hub.",
        );
    }
    let mut ids = HashSet::new();
    for row in values["devices"].as_array().into_iter().flatten() {
        let owner = if id == "sonos" {
            id.to_owned()
        } else {
            let slug = row["name"]
                .as_str()
                .and_then(crate::catalog::slug)
                .unwrap_or_default();
            format!("{id}-{slug}")
        };
        if !allowed_host(policies.get(&owner), row) {
            return problem("devices", "Choose addresses within the saved networks.");
        }
        if !valid_port(row) {
            return problem(
                "devices",
                "Choose the normal device port or one from 1024 to 65535.",
            );
        }
        if id == "frigate" && row.get("authenticated").is_some() {
            return problem(
                "devices",
                "The hub checks whether each camera has a saved sign-in.",
            );
        }
        let has_secret = |field| {
            digest::key(row, field)
                .is_some_and(|key| checked.secrets.contains_key(&key) || sealed.contains(&key))
        };
        match id {
            "bambu" | "sonos" => {
                let field = if id == "bambu" {
                    "serial"
                } else {
                    "speaker_id"
                };
                let serial = row[field].as_str().unwrap_or_default();
                if !config::safe_id(serial, 64, id == "sonos") || !ids.insert(serial) {
                    return problem("devices", "Enter a valid, unique device ID.");
                }
            }
            "frigate" if row["backend"] == "reolink" => {
                if !has_secret("password") {
                    return problem(
                        "devices",
                        "Enter the password and user name for the Reolink camera.",
                    );
                }
                if row["channel"].as_u64().unwrap_or(0) > 63 {
                    return problem("devices", "Choose a camera channel from 0 to 63.");
                }
            }
            "ev" => {
                let min = row["min_amps"].as_u64().unwrap_or(6);
                let max = row["max_amps"].as_u64().unwrap_or(80);
                if !(6..=80).contains(&min)
                    || !(min..=80).contains(&max)
                    || !(1..=3).contains(&row["phases"].as_u64().unwrap_or(3))
                    || !(1..=1000).contains(&row["nominal_voltage"].as_u64().unwrap_or(230))
                {
                    return problem(
                        "devices",
                        "Use 6 to 80 amps, 1 to 3 phases and a voltage from 1 to 1000.",
                    );
                }
                if row["transport"] == "ocpp" {
                    if !row["bind"].is_string()
                        || row["heartbeat_interval_secs"] == 0
                        || has_secret("password")
                        || row["id_tag"]
                            .as_str()
                            .is_some_and(|s| !config::safe_id(s, 20, true))
                        || row["charge_point_id"]
                            .as_str()
                            .is_some_and(|s| !config::safe_id(s, 64, true))
                    {
                        return problem("devices","Enter the hub address and check the OCPP identifiers. Omit the password.");
                    }
                } else if !row["host"].is_string() {
                    return problem("devices", "Enter the charger's address.");
                }
            }
            _ => {}
        }
    }
    Ok(())
}
// Keep the typed decoder for old tables. Validate before deriving any
// authority, including on a later read of a managed file.
pub(crate) fn legacy(
    id: &str,
    old: &Value,
    names: &mut HashSet<String>,
) -> Result<Value, ConfigError> {
    macro_rules! decode {
        ($ty:ty,$validate:path) => {{
            let section: $ty = serde_json::from_value(old.clone())
                .map_err(|_| ConfigError::Validation(format!("Check the [{id}] settings.")))?;
            $validate(&section, names)?;
            serde_json::to_value(section)
                .map_err(|_| ConfigError::Validation(format!("Invalid [{id}] settings.")))?
        }};
    }
    Ok(match id {
        "unifi" => decode!(config::UnifiSection, config::validate_unifi_section),
        "sonos" => decode!(config::SonosSection, config::validate_sonos_section),
        "frigate" => decode!(config::FrigateSection, config::validate_frigate_section),
        "bambu" => decode!(config::BambuSection, config::validate_bambu_section),
        "ev" => decode!(config::EvSection, config::validate_ev_section),
        _ => return Err(ConfigError::Validation("Unknown local integration".into())),
    })
}

// Network policies follow the adapter identity, never the row index. Keep
// them outside the editable device list and the guest's setup fields.
fn network_policies(values: &Value) -> Result<BTreeMap<String, Vec<String>>, String> {
    let Some(raw) = values.get("allowed_cidrs") else {
        return Ok(Default::default());
    };
    let policies: BTreeMap<String, Vec<String>> =
        serde_json::from_value(raw.clone()).map_err(|_| "Invalid home networks")?;
    for ranges in policies.values() {
        config::require_strictly_local_cidrs("allowed_cidrs", ranges).map_err(|e| e.to_string())?;
    }
    Ok(policies)
}

fn allowed_host(ranges: Option<&Vec<String>>, item: &Value) -> bool {
    ranges.is_none_or(|ranges| {
        item["host"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .is_some_and(|ip| wrath_core::ipv4_in_cidrs(ip, ranges))
    })
}

// Only convert forms the previous hub wrote. A hand-written endpoint may
// have a private prefix or custom trust policy. Keep its typed table intact.
pub(super) fn upgrade_form(
    id: &str,
    raw: &Value,
    names: &BTreeMap<String, String>,
) -> Option<DriverSettings> {
    let mut form = json!({"enabled":raw["enabled"].as_bool()?});
    // Decode first so omitted ranges retain the old adapter's defaults too.
    let decoded = legacy(id, raw, &mut HashSet::new()).ok()?;
    if matches!(id, "unifi" | "sonos") {
        form["allowed_cidrs"][id] = decoded["allowed_cidrs"].clone();
    }
    let allowed = |value: &Value, fields: &[&str]| {
        value
            .as_object()
            .is_some_and(|m| m.keys().all(|k| fields.contains(&k.as_str())))
    };
    match id {
        "unifi" => {
            if !allowed(
                raw,
                &[
                    "enabled",
                    "name",
                    "console_host",
                    "console_port",
                    "auth_kind",
                    "integration_api",
                    "secret_handle",
                    "pinned_ca_pem",
                    "allowed_cidrs",
                ],
            ) || raw["name"] != id
                || raw["integration_api"] != true
                || raw["secret_handle"] != "secret://unifi-api_key"
            {
                return None;
            }
            form["host"] = raw["console_host"].clone();
            form["port"] = decoded["console_port"].clone();
            form["api_key"] = raw["secret_handle"].clone();
            form["pins"] = json!({"pinned_ca_pem":raw["pinned_ca_pem"].as_str()?});
        }
        "sonos" => {
            if !allowed(raw, &["enabled", "name", "speakers", "allowed_cidrs"]) || raw["name"] != id
            {
                return None;
            }
            let mut rows = Vec::new();
            for speaker in raw["speakers"].as_array()? {
                if !allowed(speaker, &["id", "host"]) {
                    return None;
                }
                rows.push(json!({"host":speaker["host"],"speaker_id":speaker["id"]}));
            }
            form["devices"] = rows.into();
        }
        _ => {
            let list = match id {
                "bambu" => "printers",
                "ev" => "chargers",
                "frigate" => "sources",
                _ => return None,
            };
            if !allowed(raw, &["enabled", list]) {
                return None;
            }
            let mut rows = Vec::new();
            for (index, item) in raw[list].as_array()?.iter().enumerate() {
                if !allowed(
                    item,
                    &[
                        "name",
                        "host",
                        "owned_prefix",
                        "backend",
                        "serial",
                        "secret_handle",
                        "access_code_handle",
                        "transport",
                        "pinned_cert_sha256",
                        "port",
                        "channel",
                        "camera_allowlist",
                        "allowed_cidrs",
                    ],
                ) || (id == "ev" && item["transport"] != "openevse")
                {
                    return None;
                }
                let owner = item["name"].as_str()?;
                let source = &decoded[list][index];
                form["allowed_cidrs"][owner] = source["allowed_cidrs"].clone();
                let slug = owner.strip_prefix(&format!("{id}-"))?;
                if item["owned_prefix"] != format!("/{id}/{slug}") {
                    return None;
                }
                let name = names
                    .get(&format!("devices.{slug}"))
                    .map_or(slug, String::as_str);
                if crate::catalog::slug(name)?.as_str() != slug {
                    return None;
                }
                let mut row = json!({"name":name,"host":item["host"]});
                if id == "frigate" {
                    row["backend"] = source["backend"].clone();
                    if source["port"] != 0 {
                        row["port"] = item["port"].clone();
                    }
                    if let Some(channel) = item.get("channel") {
                        row["channel"] = channel.clone();
                    }
                    if let Some(cameras) = item.get("camera_allowlist") {
                        if cameras.as_array()?.iter().any(|id| {
                            id.as_str()
                                .is_none_or(|s| s.trim().is_empty() || s.contains(','))
                        }) {
                            return None;
                        }
                        row["camera_allowlist"] = join(cameras);
                    }
                } else if ["port", "channel", "camera_allowlist"]
                    .iter()
                    .any(|key| item.get(key).is_some())
                {
                    return None;
                }
                if id == "bambu" {
                    row["serial"] = item["serial"].clone();
                }
                let key = digest::key(&row, digest::credential_name(id))?;
                if id == "bambu" {
                    form["pins"][&key] =
                        json!({"pinned_cert_sha256":item["pinned_cert_sha256"].as_str()?});
                }
                if let Some(handle) = item
                    .get("secret_handle")
                    .or_else(|| item.get("access_code_handle"))
                {
                    if *handle != format!("secret://{}", vault_name(id, &key)) {
                        return None;
                    }
                    form[&key] = handle.clone();
                }
                rows.push(row);
            }
            form["devices"] = rows.into();
        }
    }
    serde_json::from_value(form).ok()
}

pub(super) fn from_legacy(id: &str, raw: &Value, enabled: bool) -> Result<PluginSettings, String> {
    if !raw.is_object() {
        return Err("Invalid legacy settings".into());
    }
    let mut raw = raw.clone();
    raw["enabled"] = enabled.into();
    let mut section = legacy(id, &raw, &mut HashSet::new()).map_err(|e| e.to_string())?;
    let mut settings = PluginSettings {
        enabled,
        ..Default::default()
    };
    let mut take = |item: &mut Value, key: String| {
        let map = item.as_object_mut().expect("validated table");
        if let Some(Value::String(handle)) = map
            .remove("secret_handle")
            .or_else(|| map.remove("access_code_handle"))
        {
            if let Some(name) = handle.trim().strip_prefix("secret://") {
                settings.legacy_names.insert(key.clone(), name.to_string());
                settings.secrets.push(key);
            }
        }
    };
    match id {
        "unifi" => {
            take(&mut section, "api_key".into());
            section["host"] = section["console_host"].take();
            section["port"] = section["console_port"].take();
        }
        "sonos" => {
            section["devices"] = section["speakers"].take();
            for row in section["devices"].as_array_mut().expect("speakers") {
                row["speaker_id"] = row["id"].take();
            }
            section["allowed_uri_hosts"] = join(&section["allowed_uri_hosts"]);
        }
        _ => {
            let list = match id {
                "bambu" => "printers",
                "ev" => "chargers",
                _ => "sources",
            };
            let mut rows = section[list].take();
            for item in rows.as_array_mut().expect("validated list") {
                let key =
                    digest::key(item, digest::credential_name(id)).ok_or("Invalid device name")?;
                take(item, key);
            }
            section = json!({"devices":rows});
        }
    }
    section["from_legacy"] = true.into();
    settings.values = section.as_object().expect("settings").clone();
    Ok(settings)
}

fn join(values: &Value) -> Value {
    Value::from(
        values
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(","),
    )
}

pub(crate) fn add_phones(
    settings: &mut PluginSettings,
    presence: Option<&config::PresenceSection>,
) {
    let Some(presence) = presence.filter(|p| p.enabled) else {
        return;
    };
    let rows = settings
        .values
        .entry("tracked_clients")
        .or_insert(json!([]));
    if let Some(rows) = rows.as_array_mut() {
        rows.extend(
            presence
                .wifi_macs
                .iter()
                .map(|(person, mac)| json!({"person":person,"mac":mac})),
        );
    }
}

pub(super) fn owner(id: &str, settings: &PluginSettings, key: &str) -> String {
    if settings.values.get("from_legacy") == Some(&Value::Bool(true)) {
        let name = if id == "unifi" {
            settings.values.get("name")
        } else {
            settings
                .values
                .get("devices")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find(|item| digest::key(item, digest::credential_name(id)).as_deref() == Some(key))
                .and_then(|item| item.get("name"))
        };
        if let Some(name) = name.and_then(Value::as_str) {
            return format!("/adapters/{}", name.trim());
        }
    }
    if matches!(id, "bambu" | "ev" | "frigate") {
        if let Some(slug) = key
            .strip_prefix("devices.")
            .and_then(|s| s.split_once('.'))
            .map(|p| p.0)
        {
            return format!("/adapters/{id}-{slug}");
        }
    }
    format!("/adapters/{id}")
}

pub(super) fn vault_name(id: &str, key: &str) -> String {
    if id == "unifi" && key == "api_key" {
        return "unifi-api_key".into();
    }
    if matches!(id, "bambu" | "ev" | "frigate") {
        if let Some((slug, field)) = key.strip_prefix("devices.").and_then(|s| s.split_once('.')) {
            return format!("{id}-{slug}-{field}");
        }
    }
    key.into()
}

#[derive(Clone)]
struct Endpoint {
    id: String,
    item: Value,
    owner: PrincipalId,
    vault: Option<Arc<VaultStore>>,
    secret: Option<String>,
    ranges: Vec<String>,
}

impl Endpoint {
    fn credential(&self) -> Result<Option<String>, String> {
        let Some(name) = &self.secret else {
            return Ok(None);
        };
        let entry = self
            .vault
            .as_ref()
            .ok_or("Turn on the vault.")?
            .get(&self.owner, name)
            .map_err(|_| "Could not open the saved credential.")?
            .ok_or("Missing device credential.")?;
        let host = self.item["host"].as_str().unwrap_or_default();
        if !entry.metadata.allowed_hosts.is_empty() && !entry.metadata.allows_host(host) {
            return Err("Save the credential again for this device.".into());
        }
        String::from_utf8(entry.value.as_bytes().to_vec())
            .map(Some)
            .map_err(|_| "Invalid credential.".into())
    }
    fn port(&self) -> u16 {
        self.item["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n != 0)
            .unwrap_or(match self.id.as_str() {
                "unifi" => 443,
                "frigate" if self.item["backend"] != "reolink" => 5000,
                "bambu" => 8883,
                "ev" if self.item["transport"] == "ocpp" => 8000,
                "sonos" => 1400,
                _ => 80,
            })
    }
    async fn address(&self) -> Result<std::net::SocketAddr, String> {
        let host = self.item["host"].as_str().ok_or("Missing host")?.trim();
        config::local_host(host)?;
        let addr = crate::runtime::resolve_local_addr("device", host, self.port(), &self.ranges)
            .await
            .map_err(|_| "Device outside local network")?;
        if !config::is_strictly_local_ip(addr.ip()) {
            return Err("Not a local device".into());
        }
        Ok(addr)
    }
}

fn endpoints(
    id: &str,
    settings: &PluginSettings,
    vault: Option<&Arc<VaultStore>>,
    defaults: &[String],
) -> Result<Vec<Endpoint>, String> {
    let all = Value::Object(settings.values.clone());
    let old = all["from_legacy"] == true;
    let policies = if old {
        Default::default()
    } else {
        network_policies(&all)?
    };
    let mut rows = if matches!(id, "unifi" | "sonos") {
        vec![all.clone()]
    } else {
        all["devices"].as_array().ok_or("Enter a device.")?.clone()
    };
    if rows.is_empty() {
        return Err("Enter a device.".into());
    }
    let mut targets = Vec::new();
    for item in &mut rows {
        let key = match id {
            "unifi" => "api_key".to_string(),
            "sonos" => String::new(),
            _ => digest::key(item, digest::credential_name(id)).ok_or("Invalid device name")?,
        };
        let ranges = if old {
            serde_json::from_value(item["allowed_cidrs"].clone())
                .map_err(|_| "Invalid home networks")?
        } else {
            let (name, prefix) = if matches!(id, "unifi" | "sonos") {
                (id.into(), format!("/{id}"))
            } else {
                let slug = crate::catalog::slug(item["name"].as_str().ok_or("Invalid name")?)
                    .ok_or("Invalid name")?;
                (format!("{id}-{slug}"), format!("/{id}/{slug}"))
            };
            let ranges = policies.get(&name).cloned().unwrap_or_else(|| defaults.to_vec());
            // Bambu publishes the configured name on the printer.
            if id != "bambu" {
                item["name"] = name.into();
            }
            item["owned_prefix"] = prefix.into();
            item["pinned_ca_pem"] = all["pins"]["pinned_ca_pem"].clone();
            item["pinned_cert_sha256"] = all["pins"][&key]["pinned_cert_sha256"].clone();
            ranges
        };
        let owner = PrincipalId::new(owner(id, settings, &key)).map_err(|e| e.to_string())?;
        let secret = settings.secrets.contains(&key).then(|| {
            settings
                .legacy_names
                .get(&key)
                .cloned()
                .unwrap_or_else(|| vault_name(id, &key))
        });
        targets.push(Endpoint {
            id: id.into(),
            item: item.clone(),
            owner,
            vault: vault.cloned(),
            secret,
            ranges,
        });
    }
    Ok(targets)
}

type Ready = tokio::sync::watch::Sender<Option<Result<(), String>>>;

pub(super) fn start(
    script: &ScriptPackage,
    settings: &PluginSettings,
    vault: Option<&Arc<VaultStore>>,
    ready: Ready,
    ranges: &[String],
) -> Result<Vec<Arc<dyn Adapter>>, String> {
    let d = script.derived();
    let mut instances: Vec<Arc<dyn Adapter>> = Vec::new();
    for endpoint in endpoints(&d.id, settings, vault, ranges)? {
        let item = &endpoint.item;
        let owner = if d.id == "bambu" {
            endpoint.owner.clone()
        } else {
            let name = item["name"].as_str().ok_or("Missing name")?.trim();
            PrincipalId::new(format!("/adapters/{name}")).map_err(|e| e.to_string())?
        };
        let path = Path::new(item["owned_prefix"].as_str().ok_or("Missing path")?.trim())
            .map_err(|e| e.to_string())?;
        let mut target = item.clone();
        target["authenticated"] = endpoint.secret.is_some().into();
        if target["camera_allowlist"].is_array() {
            target["camera_allowlist"] = join(&target["camera_allowlist"]);
        }
        let values = if matches!(d.id.as_str(), "unifi" | "sonos") {
            target
        } else {
            json!({"devices":[target]})
        };
        if endpoint.secret.is_some() {
            endpoint.credential()?;
        }
        let broker = Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory())));
        let ready = (d.id == "unifi").then(|| ready.clone());
        let instance = ScriptAdapter::new(
            script.clone(),
            broker,
            Arc::new(wrath_plugin_host::MemoryKv::new()),
            values,
        )
        .with_local_session(owner, path, move || {
            Box::new(Session {
                ready: ready.clone(),
                endpoint: endpoint.clone(),
                http: Default::default(),
                stream: Default::default(),
            })
        })
        .map_err(|e| e.to_string())?;
        instances.push(Arc::new(instance));
    }
    Ok(instances)
}

struct Session {
    ready: Option<Ready>,
    endpoint: Endpoint,
    http: http::Client,
    stream: streams::Stream,
}

#[async_trait::async_trait]
impl LocalSession for Session {
    async fn exchange(&mut self, operation: &str, request: Value) -> Result<Value, String> {
        let timeout = self.endpoint.item["request_timeout_secs"]
            .as_u64()
            .unwrap_or(15)
            .clamp(1, 120);
        let exchange = async {
            if operation == "fetch" {
                let sites = request["path"]
                    .as_str()
                    .is_some_and(|path| path.starts_with("/proxy/network/integration/v1/sites?"));
                let result = self.http.fetch(&self.endpoint, request).await;
                if let Some(ready) = &self.ready {
                    let status = result.as_ref().ok().and_then(|r| r["status"].as_u64());
                    let outcome = match status {
                        Some(401 | 403) => Err("UniFi console refused the credential".to_string()),
                        Some(200..=299) if sites => return result,
                        Some(200..=299) => Ok(()),
                        _ => Err(result
                            .as_ref()
                            .err()
                            .cloned()
                            .unwrap_or_else(|| "Console unavailable".into())),
                    };
                    ready.send_if_modified(|state| {
                        if state.is_none() {
                            *state = Some(outcome);
                            true
                        } else {
                            false
                        }
                    });
                    self.ready = None;
                }
                result
            } else {
                self.stream
                    .exchange(&self.endpoint, operation, request)
                    .await
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(timeout), exchange)
            .await
            .map_err(|_| "Device timed out")?
    }
}

pub(crate) fn still_request(item: &Value, fact: &wrath_core::Event) -> Option<String> {
    let f = &fact.payload;
    let camera = f["camera"].as_str()?;
    if f["kind"] != "jpeg"
        || !digest::service_id(camera)
        || fact.emitter.as_str() != format!("/adapters/{}", item["name"].as_str()?.trim())
        || fact.path.as_str()
            != format!("{}/cameras/{camera}", item["owned_prefix"].as_str()?.trim())
    {
        return None;
    }
    let path = f["path"].as_str()?;
    let (id, target) = if item["backend"] == "reolink" {
        let n = item["channel"].as_u64().unwrap_or(0);
        if path != "/cgi-bin/api.cgi" || f["query"] != json!(["cmd=Snap", format!("channel={n}")]) {
            return None;
        }
        (
            format!("channel{n}"),
            format!("{path}?cmd=Snap&channel={n}"),
        )
    } else {
        let id = path.strip_prefix("/api/")?.strip_suffix("/latest.jpg")?;
        if id.is_empty()
            || id.len() > 96
            || id.starts_with('.')
            || id.contains("..")
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || !(f["query"].is_null() || f["query"] == json!([]))
        {
            return None;
        }
        (id.to_owned(), path.to_owned())
    };
    let allow = if item["camera_allowlist"].is_array() {
        join(&item["camera_allowlist"])
    } else {
        item["camera_allowlist"].clone()
    };
    let allow = allow.as_str().unwrap_or_default();
    (allow.is_empty()
        || allow
            .split(',')
            .any(|a| a.trim() == camera || a.trim() == id))
    .then_some(target)
}

pub(crate) async fn snapshot(
    plugins: &super::Plugins,
    section: &DriverSettings,
    vault: Option<&Arc<VaultStore>>,
    fact: &wrath_core::Event,
) -> Option<Vec<u8>> {
    let plugin = plugins.get("frigate")?;
    if !matches!(plugin.program, super::Program::Script(_)) {
        return None;
    }
    let settings = plugin.validate(section).ok()?;
    for target in endpoints("frigate", &settings, vault, &plugin.derived.lan_cidrs).ok()? {
        if let Some(path) = still_request(&target.item, fact) {
            return http::Client::default().snapshot(&target, path).await.ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printer_keeps_its_display_name_separate_from_its_owner() {
        let mut settings = PluginSettings::default();
        settings.values.insert("devices".into(), json!([{"name":"Studio Printer"}]));
        let targets = endpoints("bambu", &settings, None, &[]).unwrap();
        assert_eq!(targets[0].item["name"], "Studio Printer");
        assert_eq!(targets[0].owner.as_str(), "/adapters/bambu-studio-printer");
        assert_eq!(targets[0].item["owned_prefix"], "/bambu/studio-printer");
    }

    #[test]
    fn migrated_network_policies_survive_validation_and_follow_the_endpoint() {
        let plugins = super::super::bundled::catalog(None);
        let ranges = json!(["192.168.1.10/32"]);
        let cases = [
            (
                "unifi",
                json!({"enabled":false,"name":"unifi","console_host":"192.168.1.10",
                "console_port":443,"integration_api":true,"secret_handle":"secret://unifi-api_key",
                "pinned_ca_pem":"certificate","allowed_cidrs":ranges}),
            ),
            (
                "sonos",
                json!({"enabled":false,"name":"sonos","allowed_cidrs":ranges,
                "speakers":[{"id":"speaker","host":"192.168.1.10"}]}),
            ),
            (
                "bambu",
                json!({"enabled":false,"printers":[{"name":"bambu-office","owned_prefix":"/bambu/office",
                "host":"192.168.1.10","serial":"printer","access_code_handle":"secret://bambu-office-access_code",
                "pinned_cert_sha256":"00".repeat(32),"allowed_cidrs":ranges}]}),
            ),
            (
                "ev",
                json!({"enabled":false,"chargers":[{"name":"ev-home","owned_prefix":"/ev/home",
                "host":"192.168.1.10","transport":"openevse","allowed_cidrs":ranges}]}),
            ),
            (
                "frigate",
                json!({"enabled":false,"sources":[{"name":"frigate-front","owned_prefix":"/frigate/front",
                "host":"192.168.1.10","backend":"frigate","allowed_cidrs":ranges},
                {"name":"frigate-back","owned_prefix":"/frigate/back","host":"192.168.1.11",
                 "backend":"frigate","allowed_cidrs":["192.168.1.11/32"]}]}),
            ),
        ];
        for (id, raw) in cases {
            let mut form =
                upgrade_form(id, &raw, &Default::default()).unwrap_or_else(|| panic!("{id}"));
            let settings = plugins[id]
                .validate(&form)
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            let targets = endpoints(id, &settings, None, &["192.168.0.0/16".into()]).unwrap();
            assert_eq!(targets[0].ranges, ["192.168.1.10/32"], "{id}");
            if id == "frigate" {
                assert_eq!(targets[1].ranges, ["192.168.1.11/32"]);
            }
            if id == "unifi" {
                form.fields.insert("host".into(), json!("192.168.1.12"));
            } else {
                form.fields.get_mut("devices").unwrap()[0]["host"] = json!("192.168.1.12");
            }
            assert!(
                plugins[id].validate(&form).is_err(),
                "{id} widened its network"
            );
        }
    }
}
