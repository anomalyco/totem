//! Read old device tables without rewriting an owner's wrath.toml.
use crate::config::{require_strictly_local_cidrs, ConfigError};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) const IDS: [(&str, &str); 9] = [
    ("shelly", "shelly"),
    ("wiz", "wiz"),
    ("govee", "govee"),
    ("tplink", "kasa"),
    ("wled", "wled"),
    ("lifx", "lifx"),
    ("meross", "meross"),
    ("sonoff", "sonoff"),
    ("ups", "ups"),
];

pub(crate) fn translate(root: &mut toml::Value) -> Result<(), ConfigError> {
    let Some(table) = root.as_table_mut() else {
        return Ok(());
    };
    for (key, id) in IDS {
        let Some(toml::Value::Table(old)) = table.get(key) else {
            continue;
        };
        let old = serde_json::to_value(old).unwrap_or_default();
        table.remove(key);
        let Some(sections) = table
            .entry("integrations")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
        else {
            continue;
        };
        if sections.contains_key(id) {
            tracing::warn!(%key, %id, "Using the new integration settings instead of the old table");
            continue;
        }
        if old["enabled"] == true {
            for node in std::iter::once(&old).chain(old["devices"].as_array().into_iter().flatten())
            {
                if let Some(ranges) = node.get("allowed_cidrs") {
                    let field = format!("{key}.allowed_cidrs");
                    let cidrs: Vec<String> =
                        serde_json::from_value(ranges.clone()).map_err(|_| {
                            ConfigError::Validation(format!("{field} must list local networks"))
                        })?;
                    require_strictly_local_cidrs(&field, &cidrs)?;
                }
            }
        }
        let mut section = json!({"enabled": old["enabled"] == true});
        if key == "ups" {
            section["devices"] = old["targets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|target| {
                    let host = target.strip_suffix(":3493").unwrap_or(target);
                    json!({"name": host, "host": host})
                })
                .collect();
        } else if matches!(key, "shelly" | "tplink" | "meross" | "sonoff" | "wled") {
            let mut devices = Vec::new();
            for item in old["devices"].as_array().into_iter().flatten() {
                let name = item["owned_prefix"]
                    .as_str()
                    .and_then(|p| p.rsplit('/').next())
                    .or_else(|| item["name"].as_str())
                    .unwrap_or_default();
                if matches!(key, "meross" | "sonoff") {
                    let mut device = json!({"name": name, "host": item["host"]});
                    for field in ["family", "garage_channels", "device_id", "dimmer"] {
                        if !item[field].is_null() && item[field] != "" {
                            device[field] = item[field].clone();
                        }
                    }
                    if key == "meross"
                        || item["sealed"] == true
                        || item["secret_handle"].is_string()
                    {
                        let Some(slug) = crate::catalog::slug(name) else {
                            tracing::warn!(%key, "Check the saved device name before entering its key.");
                            section["enabled"] = Value::Bool(false);
                            continue;
                        };
                        let slot = format!("devices.{slug}.key");
                        section[&slot] = Value::from(format!("secret://{slot}"));
                        tracing::warn!(%key, %slot, "Check the device key in Settings > Integrations. Keys from wrath.toml must be saved under the integration.");
                    }
                    devices.push(device);
                } else if key == "tplink" {
                    if item["transport"] == "klap" || item["secret_handle"].is_string() {
                        tracing::warn!("TP-Link KLAP is unavailable. The saved sign-in was kept.");
                        continue;
                    }
                    let tcp = item["kasa_udp"] != true;
                    if !devices.is_empty() && section["tcp"] != tcp {
                        tracing::warn!("Kasa uses one transport for all devices. Check the TCP setting for mixed devices.");
                    }
                    section["tcp"] = Value::Bool(tcp || section["tcp"] == true);
                    devices.push(
                        json!({"name": name, "host": item["host"].as_str().unwrap_or_default()}),
                    );
                } else {
                    let host = item["device_base_url"]
                        .as_str()
                        .and_then(|s| url::Url::parse(s).ok())
                        .and_then(|url| url.host_str().map(str::to_owned))
                        .unwrap_or_default();
                    if key == "wled" {
                        if !item["device_base_url"]
                            .as_str()
                            .is_some_and(|url| url.starts_with("http://"))
                        {
                            tracing::warn!(
                                "WLED needs a local HTTP address. Check the controller settings."
                            );
                            section["enabled"] = Value::Bool(false);
                        }
                        devices.push(json!({"name": name, "host": host}));
                        continue;
                    }
                    let family = item["family"].as_str().unwrap_or("switch");
                    devices.push(json!({"name": name, "host": host, "family": family}));
                    if item["secret_handle"].is_string() {
                        tracing::warn!("Shelly now uses Digest authentication. Check the password in Settings > Integrations.");
                    }
                }
            }
            if devices.is_empty() {
                section["enabled"] = Value::Bool(false);
            }
            section["devices"] = Value::Array(devices);
        } else {
            let mut lights = BTreeMap::new();
            for target in old["static_targets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if let Ok(addr) = target.parse::<std::net::SocketAddrV4>() {
                    let host = addr.ip().to_string();
                    lights.insert(host.clone(), host);
                }
            }
            for light in old["lights"].as_array().into_iter().flatten() {
                if let (Some(target), Some(name)) = (light["target"].as_str(), light["id"].as_str())
                {
                    if let Ok(addr) = target.parse::<std::net::SocketAddrV4>() {
                        lights.insert(addr.ip().to_string(), name.to_string());
                    }
                }
            }
            section["lights"] = lights
                .into_iter()
                .map(|(host, name)| json!({"host": host, "name": name}))
                .collect();
        }
        tracing::warn!(%key, %id, "Using the bundled integration. Review its devices in Settings > Integrations. Custom ports, network ranges, device paths and polling intervals no longer apply.");
        if let Ok(value) = toml::Value::try_from(section) {
            sections.insert(id.into(), value);
        }
    }
    Ok(())
}

/// Convert only the hub's own old files. Never replace an existing driver
/// file or consume an arbitrary vault handle from a hand-edited table.
pub(crate) fn migrate_saved(
    config: &crate::config::DaemonConfig,
    vault: Option<&wrath_adapter_vault::VaultStore>,
) {
    use crate::managed::{managed_file, parse_managed, split_names, KnownFiles};
    let dir = &config.daemon.data_dir;
    for (old, id) in IDS {
        let file = managed_file(dir, old);
        if config.integrations.contains_key(id) || file.is_symlink() || !file.is_file() {
            continue;
        }
        let target = managed_file(dir, id);
        if old != id && target.try_exists().unwrap_or(true) {
            tracing::warn!(%id, "Both old and new settings exist. Keeping the old file for review.");
            continue;
        }
        let migrate = || -> std::io::Result<()> {
            let raw = std::fs::read_to_string(&file)?;
            let (body, names) = split_names(&raw).map_err(std::io::Error::other)?;
            let doc: toml::Table = toml::from_str(&body).map_err(std::io::Error::other)?;
            if !doc.contains_key(old) {
                return Ok(());
            }
            let mut parsed = parse_managed(old, &raw, |_| None).map_err(std::io::Error::other)?;
            let Some(section) = parsed.integrations.get_mut(id) else {
                return Ok(());
            };
            let group = if matches!(old, "wiz" | "lifx") {
                "lights"
            } else {
                "devices"
            };
            if let Some(devices) = section.fields.get_mut(group).and_then(Value::as_array_mut) {
                for device in devices {
                    if let Some(name) = device["name"]
                        .as_str()
                        .and_then(|slug| names.get(&format!("{group}.{slug}")))
                    {
                        device["name"] = Value::from(name.clone());
                    }
                }
            }
            if matches!(old, "shelly" | "meross" | "sonoff") {
                let protected = doc[old]
                    .get("devices")
                    .and_then(toml::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|d| d.get("secret_handle").is_some());
                for device in protected {
                    let store =
                        vault.ok_or_else(|| std::io::Error::other("turn on the vault first"))?;
                    migrate_credential(store, id, device, section)?;
                }
            }
            // Keep the original beside the replacement for rollback, including
            // unsupported transport options and old secret references.
            let contents = section.render(id, &names)?;
            let mut files = KnownFiles::default();
            files.write_file(dir, id, &contents)?;
            if old != id {
                files.remove_file(dir, old)?;
            }
            Ok(())
        };
        if let Err(error) = migrate() {
            tracing::warn!(%id, %error, "Could not upgrade the saved integration. The old file was kept.");
        }
    }
}

fn migrate_credential(
    store: &wrath_adapter_vault::VaultStore,
    id: &str,
    device: &toml::Value,
    section: &mut crate::driver::DriverSettings,
) -> std::io::Result<()> {
    use std::io::Error;
    use wrath_core::PrincipalId;
    let missing = || Error::other("check the saved credential and device address");
    let name = device
        .get("name")
        .and_then(toml::Value::as_str)
        .ok_or_else(missing)?;
    let slug = name.strip_prefix(&format!("{id}-")).ok_or_else(missing)?;
    let field = if id == "shelly" { "password" } else { "key" };
    let key = format!("{name}-{field}");
    if device.get("secret_handle").and_then(toml::Value::as_str)
        != Some(format!("secret://{key}").as_str())
    {
        return Err(missing());
    }
    let owner = PrincipalId::new(format!("/adapters/{name}")).map_err(Error::other)?;
    let mut entry = store
        .get(&owner, &key)
        .map_err(Error::other)?
        .ok_or_else(missing)?;
    let principal = PrincipalId::new(format!("/adapters/{id}")).map_err(Error::other)?;
    let slot = format!("devices.{slug}.{field}");
    let host = super::digest::host(&section.fields, &slot).ok_or_else(missing)?;
    if !entry.metadata.allows_host(&host) {
        return Err(missing());
    }
    entry.metadata.adapter_id = principal.clone();
    entry.metadata.secret_name = slot.clone();
    entry.metadata.allowed_hosts = vec![host];
    if let Some(existing) = store.get(&principal, &slot).map_err(Error::other)? {
        if existing.metadata.allowed_hosts != entry.metadata.allowed_hosts
            || existing.value.as_bytes() != entry.value.as_bytes()
        {
            return Err(Error::other("a different credential is already saved"));
        }
    } else {
        store.put(entry).map_err(Error::other)?;
    }
    section
        .fields
        .insert(slot.clone(), Value::from(format!("secret://{slot}")));
    Ok(())
}

/// Only the host can add a path outside a script's namespace. Limit the
/// compatibility alias to a configured device, a known family and channel.
pub(crate) fn channel_alias(
    path: &str,
    settings: &crate::driver::DriverSettings,
) -> Option<wrath_core::Path> {
    let (id, device) = path.strip_prefix('/')?.split_once('/')?;
    if id == "lifx" {
        let (slug, zone) = device.rsplit_once("-zone-")?;
        let zone = zone.parse::<u8>().ok()?;
        let configured = settings
            .fields
            .get("lights")?
            .as_array()?
            .iter()
            .any(|light| {
                light["name"]
                    .as_str()
                    .and_then(crate::catalog::slug)
                    .as_deref()
                    == Some(slug)
            });
        if !configured {
            return None;
        }
        return wrath_core::Path::new(format!("/lifx/{slug}/zones/{zone}")).ok();
    }
    let (slug, channel) = device.rsplit_once('-')?;
    let at = channel.find(|c: char| c.is_ascii_digit())?;
    let (family, index) = channel.split_at(at);
    let prefix = match (id, family) {
        ("meross", "switch" | "outlet" | "bulb" | "cover") => "meross",
        ("sonoff", "switch" | "outlet") => "sonoff",
        ("wled", "strip" | "seg") => "wled",
        ("shelly", "switch" | "light" | "cover") => "shelly",
        ("kasa", "plug" | "bulb" | "dimmer" | "outlet") => "tplink",
        _ => return None,
    };
    let family = if family == "plug" { "switch" } else { family };
    let index = index.parse::<u16>().ok()?;
    let known = settings
        .fields
        .get("devices")?
        .as_array()?
        .iter()
        .any(|device| {
            device["name"]
                .as_str()
                .and_then(crate::catalog::slug)
                .as_deref()
                == Some(slug)
        });
    if !known {
        return None;
    }
    if id == "wled" && family == "strip" && index == 0 {
        return wrath_core::Path::new(format!("/wled/{slug}/strip")).ok();
    }
    wrath_core::Path::new(format!("/{prefix}/{slug}/{family}/{index}")).ok()
}
