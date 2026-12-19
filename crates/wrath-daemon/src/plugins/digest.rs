//! Each LAN device gets one script context and its own host-bound credential.
use super::{form_field, problem, Derived, FormField, FormProblem, Map, Value};
use crate::catalog::slug;
use std::sync::Arc;
use wrath_adapter_vault::egress::HttpAuth;
use wrath_core::Adapter;

pub(super) fn grouped(d: &Derived) -> bool {
    (d.id == "notify" && d.secret_fields == ["secret"])
        || (matches!(
            d.id.as_str(),
            "tv" | "tuya" | "hvac" | "solar" | "irrigation" | "bambu" | "ev" | "frigate"
        ) && d.discovery.targets.as_deref() == Some("devices")
            && d.secret_fields == [credential_name(&d.id)])
        || (d.id == "shelly"
            && matches!(&d.http.auth, Some(HttpAuth::Digest { secret, .. }) if secret == "password")
            && d.discovery.targets.as_deref() == Some("devices")
            && d.fields
                .iter()
                .any(|f| f.key == "devices" && f.items.iter().any(|i| i.key == "family")))
        || d.http
            .body_auth
            .as_ref()
            .is_some_and(|(_, field)| field == "key")
            && d.discovery.targets.as_deref() == Some("devices")
}

pub(super) fn credential_name(id: &str) -> &'static str {
    match id {
        "shelly" | "irrigation" | "ev" => "password",
        "bambu" => "access_code",
        "frigate" => "token",
        "tuya" => "local_key",
        "solar" => "token",
        "notify" => "secret",
        _ => "key",
    }
}

fn group(field: &str) -> &'static str {
    if field == "secret" {
        "channels"
    } else {
        "devices"
    }
}

fn field(d: &Derived) -> &'static str {
    credential_name(&d.id)
}

pub(super) fn fields(d: &Derived) -> Vec<FormField> {
    let mut fields: Vec<_> = d.fields.iter().map(form_field).collect();
    if grouped(d) {
        if let Some(i) = fields.iter().position(|f| f.key == field(d)) {
            let credential = fields.remove(i);
            if let Some(items) = fields
                .iter_mut()
                .find(|f| f.key == group(field(d)))
                .and_then(|f| f.fields.as_mut())
            {
                if let Some(kind) = items
                    .iter_mut()
                    .find(|i| i.key == "family" && field(d) == "password")
                {
                    kind.default = Some(Value::from("switch"));
                    for choice in kind.options.iter_mut().flatten() {
                        choice.label = match choice.value.as_str() {
                            "switch" => "Switch or plug",
                            "light" => "Dimmer",
                            "cover" => "Shutter or blind",
                            _ => &choice.label,
                        }
                        .to_string();
                    }
                }
                if d.id == "frigate" {
                    items.retain(|item| item.key != "authenticated");
                    let mut password = credential.clone();
                    password.key = "password".into();
                    password.label = "Password".into();
                    password.required = true;
                    items.push(password);
                }
                items.push(credential);
                for item in items {
                    let (field, value) = match (d.id.as_str(), item.key.as_str()) {
                        ("frigate", "token") => ("backend", "frigate"),
                        ("frigate", "username" | "password" | "channel") => ("backend", "reolink"),
                        (
                            "ev",
                            "bind"
                            | "id_tag"
                            | "heartbeat_interval_secs"
                            | "stack_level"
                            | "charge_point_id",
                        ) => ("transport", "ocpp"),
                        ("ev", "username" | "password" | "host" | "auto_release") => {
                            ("transport", "openevse")
                        }
                        ("tv", "key") => ("brand", "bravia"),
                        ("notify", "topic") => {
                            item.required = true;
                            ("kind", "ntfy")
                        }
                        ("solar", "transport") => ("dialect", "dsmr"),
                        ("solar", "host" | "port") => {
                            item.required = item.key == "host";
                            ("transport", "tcp")
                        }
                        ("solar", "topic") => {
                            item.required = true;
                            ("transport", "mqtt")
                        }
                        ("solar", "scheme" | "token") => ("dialect", "envoy"),
                        ("solar", "sunspec_base" | "unit_id" | "meter_role") => {
                            ("dialect", "sunspec")
                        }
                        ("hvac", "venstar_unit") => ("kind", "venstar"),
                        ("hvac", "midea_version") => ("kind", "midea"),
                        ("hvac", "key") => ("midea_version", "2"),
                        _ => continue,
                    };
                    item.only_when = Some(wrath_protocol::integration_admin::OnlyWhen {
                        field: field.into(),
                        value: value.into(),
                    });
                }
            }
        }
    }
    fields
}

pub(super) fn key(device: &Value, field: &str) -> Option<String> {
    let slug = slug(device["name"].as_str()?)?;
    let field = if field == "token" && device["backend"] == "reolink" {
        "password"
    } else {
        field
    };
    Some(format!("{}.{slug}.{field}", group(field)))
}

pub(super) fn keys<'a>(
    d: &Derived,
    values: &'a Map<String, Value>,
) -> impl Iterator<Item = String> + 'a {
    let field = field(d);
    values
        .get(group(field))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(move |item| key(item, field))
}

pub(super) fn secret_kind(
    values: &Map<String, Value>,
    target: &str,
) -> wrath_adapter_vault::SecretKind {
    use wrath_adapter_vault::SecretKind;
    if values
        .get("channels")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|c| c["kind"] == "webhook" && key(c, "secret").as_deref() == Some(target))
    {
        SecretKind::HmacSigningKey
    } else {
        SecretKind::StaticToken
    }
}

pub(super) fn host(values: &Map<String, Value>, target: &str) -> Option<String> {
    let field = target.rsplit('.').next()?;
    let item = values
        .get(group(field))?
        .as_array()?
        .iter()
        .find(|item| key(item, field).as_deref() == Some(target))?;
    if field == "secret" {
        return channel_url(item)?.host_str().map(str::to_owned);
    }
    item.get("host")?.as_str().map(str::to_owned)
}

pub(super) fn extract(
    derived: &Derived,
    values: &mut Map<String, Value>,
    checked: &mut super::Checked,
) -> Result<(), FormProblem> {
    let field = field(derived);
    if values.contains_key(field) {
        return problem("devices", "Enter each credential beside its device.");
    }
    let Some(devices) = values.get_mut(group(field)).and_then(Value::as_array_mut) else {
        return Ok(());
    };
    let Some(spec) = derived.fields.iter().find(|spec| spec.key == field) else {
        return problem("devices", "Check the credential field.");
    };
    let mut names = std::collections::BTreeSet::new();
    let group = group(field);
    for (i, device) in devices.iter_mut().enumerate() {
        let Some(id) = key(device, field) else {
            return problem(&format!("{group}.{i}.name"), "Enter a device name.");
        };
        // Each row owns one path, even if two backends use different secret fields.
        if !names.insert(id.rsplit_once('.').expect("grouped credential").0.to_owned()) {
            return problem(
                &format!("{group}.{i}.name"),
                "Choose a different device name.",
            );
        }
        if super::local::supported(&derived.id)
            && device["id"].as_str().is_some_and(|given| {
                Some(given) == slug(device["name"].as_str().unwrap_or_default()).as_deref()
            })
        {
            device.as_object_mut().expect("device").remove("id");
        }
        let field = if derived.id == "frigate" && device["backend"] == "reolink" {
            "password"
        } else {
            field
        };
        let user = if matches!(derived.id.as_str(), "ev" | "frigate") {
            device
                .as_object_mut()
                .and_then(|row| row.remove("username"))
        } else {
            None
        };
        if user.is_some() && !device[field].is_string() {
            return problem(
                &format!("{group}.{i}.username"),
                "The user name is kept sealed with the password. Enter both together.",
            );
        }
        if let Some(credential) = device.as_object_mut().and_then(|d| d.remove(field)) {
            let path = format!("{group}.{i}.{field}");
            if let Some(Value::String(credential)) =
                super::check_value(derived, spec, &path, &credential)?
            {
                let credential = match derived.id.as_str() {
                    "ev" | "frigate" if field == "password" => {
                        let Some(name) = user
                            .as_ref()
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && s.len() <= 256 && !s.contains(':'))
                        else {
                            return problem(&path, "Enter the user name with the password.");
                        };
                        serde_json::json!({"username":name,"password":credential}).to_string()
                    }
                    "bambu"
                        if credential.len() != 8
                            || !credential.bytes().all(|b| b.is_ascii_alphanumeric()) =>
                    {
                        return problem(
                            &path,
                            "Enter the 8 letters and numbers shown on the printer.",
                        )
                    }
                    "irrigation" => {
                        use md5::{Digest, Md5};
                        format!("{:x}", Md5::digest(credential.as_bytes()))
                    }
                    "tuya"
                        if !(credential.len() == 16
                            && credential.bytes().all(|b| b.is_ascii_graphic())
                            || credential.len() == 32
                                && credential.bytes().all(|b| b.is_ascii_hexdigit())) =>
                    {
                        return problem(
                            &path,
                            "Enter the 16-character local key shown on the Tuya developer site.",
                        );
                    }
                    "hvac"
                        if !credential.split_once(':').is_some_and(|(a, b)| {
                            [a, b].iter().all(|part| {
                                part.len() == 32 && part.bytes().all(|b| b.is_ascii_hexdigit())
                            })
                        }) =>
                    {
                        return problem(&path, "Enter the hex token and key separated by a colon.");
                    }
                    _ => credential,
                };
                checked.secrets.insert(id, credential);
            }
        }
    }
    Ok(())
}

fn channel_url(device: &Value) -> Option<url::Url> {
    let raw = device["url"].as_str()?;
    let url = url::Url::parse(raw).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && !raw.contains(['@', '\\'])
        && !url.path().starts_with("//")
        && url.host_str()?.parse::<std::net::Ipv4Addr>().is_ok())
    .then_some(url)
}

pub(super) fn service_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && !matches!(id, "." | "..")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

fn tv_id(device: &Value) -> Option<String> {
    match device.get("id") {
        Some(id) => id.as_str().map(str::to_owned),
        None => slug(device["name"].as_str()?),
    }
    .filter(|id| service_id(id))
}

pub(super) fn check_service(
    d: &Derived,
    checked: &mut super::Checked,
    saved: &Map<String, Value>,
    sealed: &std::collections::BTreeSet<String>,
) -> Result<(), FormProblem> {
    let values = &mut checked.values;
    let port_ok = |port: u64| matches!(port, 80 | 443 | 1024..=65535);
    if matches!(d.id.as_str(), "calendar" | "media") {
        if values
            .get("port")
            .is_some_and(|n| !n.as_u64().is_some_and(port_ok))
        {
            return problem("port", "Choose port 80, 443 or one from 1024 to 65535.");
        }
        if values
            .get("host")
            .and_then(Value::as_str)
            .is_some_and(super::bundled::dns_name)
            && values.get("scheme").and_then(Value::as_str) != Some("https")
        {
            return problem("scheme", "Choose HTTPS to use a server name.");
        }
        let token = sealed.contains("token") || checked.secrets.contains_key("token");
        if token && values.get("scheme").and_then(Value::as_str) == Some("http") {
            return problem("scheme", "Choose HTTPS to send an access token.");
        }
        if sealed.contains("token")
            && !checked.secrets.contains_key("token")
            && !saved.is_empty()
            && ["host", "port", "scheme"]
                .iter()
                .any(|key| saved.get(*key) != values.get(*key))
        {
            return problem("token", "Enter the token again for the new address.");
        }
        for key in ["feed_path", "path"] {
            if values.get(key).and_then(Value::as_str).is_some_and(|p| {
                !p.starts_with('/')
                    || p.starts_with("//")
                    || p.contains(['?', '#', '\\'])
                    || p.chars().any(char::is_control)
            }) {
                return problem(
                    key,
                    "Enter a path starting with / without a query or fragment.",
                );
            }
        }
        if values
            .get("snapshot_period_secs")
            .is_some_and(|n| !n.as_u64().is_some_and(|n| (1..=3600).contains(&n)))
        {
            return problem(
                "snapshot_period_secs",
                "Choose an interval from 1 to 3600 seconds.",
            );
        }
    }
    if d.id == "tv" {
        if values
            .get("poll_interval_secs")
            .is_some_and(|v| !v.as_u64().is_some_and(|s| (5..=3600).contains(&s)))
        {
            return problem(
                "poll_interval_secs",
                "Choose an interval from 5 to 3600 seconds.",
            );
        }
        let mut ids = std::collections::BTreeSet::new();
        for row in values["devices"].as_array().into_iter().flatten() {
            if !tv_id(row).is_some_and(|id| ids.insert(id)) {
                return problem("devices", "Give each TV a different ID using up to 64 letters, digits, periods, hyphens or underscores.");
            }
            if let Some(slot) =
                key(row, "key").filter(|k| sealed.contains(k) && !checked.secrets.contains_key(k))
            {
                if saved
                    .get("devices")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .find(|v| key(v, "key").as_ref() == Some(&slot))
                    .is_some_and(|old| old["port"] != row["port"] || old["host"] != row["host"])
                {
                    return problem("devices", "Enter the key again for the new TV address.");
                }
            }
        }
    }
    if let Some(list) = values
        .get("initial_players")
        .and_then(Value::as_str)
        .filter(|_| d.id == "media")
    {
        let mut ids = std::collections::BTreeSet::new();
        if list
            .split(',')
            .map(str::trim)
            .any(|id| !service_id(id) || !ids.insert(id))
            || ids.len() > 64
        {
            return problem(
                "initial_players",
                "List up to 64 different player IDs, separated by commas.",
            );
        }
    }
    if d.id == "notify" {
        let ranges = values
            .get("allowed_cidrs")
            .and_then(Value::as_str)
            .into_iter()
            .flat_map(|v| v.split(','))
            .map(|v| v.trim().to_owned())
            .collect::<Vec<_>>();
        if !ranges.is_empty()
            && crate::config::require_strictly_local_cidrs("allowed_cidrs", &ranges).is_err()
        {
            return problem("allowed_cidrs", "Enter home network ranges only.");
        }
        let Some(channels) = values.get_mut("channels").and_then(Value::as_array_mut) else {
            return problem("channels", "Add a channel.");
        };
        for (index, channel) in channels.iter_mut().enumerate() {
            let Some(name) = channel["name"]
                .as_str()
                .and_then(slug)
                .filter(|s| s.len() <= 64)
            else {
                return problem("channels", "Choose a shorter channel name.");
            };
            channel["name"] = Value::from(name);
            let slot = key(channel, "secret").ok_or_else(|| FormProblem {
                field: "channels".into(),
                message: "Choose a channel name.".into(),
            })?;
            let credential = checked.secrets.contains_key(&slot) || sealed.contains(&slot);
            if channel["kind"] == "mock" {
                if credential {
                    return problem("channels", "A test channel needs no key.");
                }
                continue;
            }
            let Some(url) = channel_url(channel) else {
                return problem("channels","Enter a local HTTP or HTTPS address without credentials, a query or a fragment.");
            };
            let ip = url
                .host_str()
                .and_then(|s| s.parse().ok())
                .expect("validated IPv4 address");
            if !wrath_core::ipv4_in_cidrs(ip, &d.lan_cidrs)
                || (!ranges.is_empty() && !wrath_core::ipv4_in_cidrs(ip, &ranges))
                || !url
                    .port_or_known_default()
                    .is_some_and(|p| port_ok(u64::from(p)))
            {
                return problem(
                    "channels",
                    "Use an address and web port on the allowed networks.",
                );
            }
            channel["url"] = Value::from(url.as_str());
            if channel["kind"] == "ntfy"
                && !channel["topic"].as_str().is_some_and(|v| {
                    (1..=64).contains(&v.len())
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                })
            {
                return problem(
                    "channels",
                    "Enter a topic with up to 64 letters, digits, hyphens or underscores.",
                );
            }
            if channel["kind"] == "webhook" && !credential {
                return problem(&format!("channels.{index}.secret"), "Enter a signing key.");
            }
            if sealed.contains(&slot)
                && !checked.secrets.contains_key(&slot)
                && saved.contains_key("channels")
            {
                let prior = saved["channels"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|v| key(v, "secret").as_ref() == Some(&slot));
                if prior.is_none_or(|v| ["kind", "url", "topic"].iter().any(|k| v[k] != channel[k]))
                {
                    return problem(
                        &format!("channels.{index}.secret"),
                        "Replace or forget the saved key when changing the destination.",
                    );
                }
            }
        }
    }
    Ok(())
}

pub(super) fn check_devices(
    derived: &Derived,
    checked: &super::Checked,
    sealed: &std::collections::BTreeSet<String>,
) -> Result<(), FormProblem> {
    if matches!(
        derived.id.as_str(),
        "tv" | "hvac" | "tuya" | "vacuum" | "irrigation" | "solar"
    ) {
        let mut names = std::collections::BTreeSet::new();
        for device in checked
            .values
            .get("devices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(slot) = key(device, credential_name(&derived.id)) else {
                return problem("devices", "Enter a device name.");
            };
            if derived.id == "vacuum" && !names.insert(slot.clone()) {
                return problem("devices", "Choose a different device name.");
            }
            if derived.id == "tuya" {
                for field in ["device_id", "uid"] {
                    if device[field].as_str().is_some_and(|v| {
                        v.len() > 64
                            || !v
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    }) {
                        return problem("devices", "Use up to 64 letters, numbers, hyphens or underscores for the device and user IDs.");
                    }
                }
                if device["dp_map"].as_str().is_some_and(|s| {
                    serde_json::from_str::<Value>(s)
                        .ok()
                        .and_then(|v| v["bindings"].as_array().map(Vec::len))
                        .is_none_or(|len| !(1..=255).contains(&len))
                }) {
                    return problem(
                        "devices",
                        "Enter a JSON map with a list of data point bindings.",
                    );
                }
            }
            let present = checked.secrets.contains_key(&slot) || sealed.contains(&slot);
            if let Some(port) = device.get("port") {
                let low_port = match derived.id.as_str() {
                    "solar" if device["dialect"] == "sunspec" => 502,
                    "solar" if device["dialect"] == "envoy" && device["scheme"] != "http" => 443,
                    "solar" if device["dialect"] == "envoy" => 80,
                    "hvac" if device["kind"] == "venstar" => 80,
                    "tv" | "irrigation" | "vacuum" => 80,
                    _ => 0,
                };
                if port
                    .as_u64()
                    .is_none_or(|n| n == 0 || (n != low_port && !(1024..=65535).contains(&n)))
                {
                    return problem(
                        "devices",
                        "Choose the usual device port or one from 1024 to 65535.",
                    );
                }
            }
            if derived.id == "tv" && present && device["brand"] != "bravia" {
                return problem("devices", "Only a Sony TV can use a pre-shared key.");
            }
            if derived.id == "hvac"
                && (device["kind"] == "midea" && device["midea_version"] == "2") != present
            {
                return problem(
                    "devices",
                    "Enter a token and key only for a version 2 Midea unit.",
                );
            }
            if derived.id == "solar" {
                if device
                    .get("unit_id")
                    .is_some_and(|v| v.as_u64().is_none_or(|unit| !(1..=247).contains(&unit)))
                {
                    return problem("devices", "Choose a Modbus unit from 1 to 247.");
                }
                if device["transport"] == "mqtt" {
                    if device["dialect"] != "dsmr"
                        || device.get("host").is_some()
                        || device.get("port").is_some()
                        || device["topic"].as_str().is_none_or(|s| {
                            wrath_adapter_mqtt::discovery::validate_concrete_mqtt_topic("topic", s)
                                .is_err()
                        })
                    {
                        return problem("devices", "Enter the exact MQTT topic of the meter.");
                    }
                } else if !device["host"].is_string() || device.get("topic").is_some() {
                    return problem("devices", "Enter a meter address.");
                }
            }
            if derived.id == "solar"
                && present
                && (device["dialect"] != "envoy" || device["scheme"] == "http")
            {
                return problem(
                    "devices",
                    "Use an access token only for an Envoy with HTTPS.",
                );
            }
            if derived.id == "irrigation" {
                let max = device
                    .get("max_run_secs")
                    .map_or(3600, |n| n.as_u64().unwrap_or(0));
                let run = device
                    .get("default_run_secs")
                    .map_or(600.min(max), |n| n.as_u64().unwrap_or(0));
                if !(1..=7200).contains(&max)
                    || !(1..=max).contains(&run)
                    || device
                        .get("max_rain_delay_hours")
                        .is_some_and(|n| n.as_u64().is_none_or(|h| h > 32767))
                {
                    return problem("devices", "Check the run time and rain delay limits.");
                }
            }
        }
    }
    Ok(())
}

// Each script sees a single target. Its broker can look up only that
// device's credential, under the one name declared by the script.
pub(super) async fn adapter(
    script: &super::ScriptPackage,
    settings: &super::PluginSettings,
    vault: Option<&Arc<super::VaultStore>>,
    mqtt: Option<&crate::config::MqttSection>,
) -> Result<Arc<dyn Adapter>, String> {
    let mut instances = Vec::new();
    let principal = script.derived().principal();
    let group = group(field(script.derived()));
    let targets = settings.values[group].as_array().ok_or("Enter a device.")?;
    for device in targets {
        let field = field(script.derived());
        let key = key(device, field).ok_or("Enter a device name.")?;
        let scoped = Arc::new(super::VaultStore::in_memory());
        if settings.secrets.contains(&key) {
            let mut entry = vault
                .ok_or("Turn on the vault.")?
                .get(&principal, settings.secret_name(&key))
                .map_err(|e| e.to_string())?
                .ok_or("Secret not found in vault")?;
            let address = host(&settings.values, &key).ok_or("Enter the device address.")?;
            let host = address.as_str();
            let kind = secret_kind(&settings.values, &key);
            let legacy_signer = settings.legacy_names.contains_key(&key)
                && kind == wrath_adapter_vault::SecretKind::HmacSigningKey
                && entry.metadata.allowed_hosts.is_empty();
            if entry.metadata.kind != kind || !(legacy_signer || entry.metadata.allows_host(host)) {
                return Err("Save the credential again for the new address.".into());
            }
            if script.derived().id == "irrigation"
                && !(entry.value.as_bytes().len() == 32
                    && entry.value.as_bytes().iter().all(u8::is_ascii_hexdigit))
            {
                return Err("Save the controller password again.".into());
            }
            entry.metadata.secret_name = field.into();
            entry.metadata.allowed_hosts = vec![host.into()];
            scoped.put(entry).map_err(|e| e.to_string())?;
        }
        let broker = Arc::new(super::EgressBroker::new(scoped));
        let mut target = device.clone();
        if script.derived().id == "tv" {
            target["id"] = Value::from(tv_id(device).ok_or("Choose a TV ID.")?);
        }
        let adapter = super::ScriptAdapter::new(
            super::bundled::instance(script, device, settings.secrets.contains(&key))?,
            broker,
            Arc::new(wrath_plugin_host::MemoryKv::new()),
            serde_json::json!({
                (group): [target],
                "default_channel": targets[0]["name"],
                "poll_interval_secs": settings.values.get("poll_interval_secs")
            }),
        );
        instances.push(
            if script.derived().id == "solar" && device["transport"] == "mqtt" {
                subscribe(adapter, device, mqtt, vault).await?
            } else {
                adapter
            },
        );
    }
    if instances.is_empty() {
        return Err("Enter a device.".into());
    }
    Ok(Arc::new(Instances(instances)))
}

/// The script receives complete messages on one exact topic. The broker
/// connection, credentials and reconnect handling stay in the hub.
async fn subscribe(
    adapter: super::ScriptAdapter,
    device: &Value,
    mqtt: Option<&crate::config::MqttSection>,
    vault: Option<&Arc<super::VaultStore>>,
) -> Result<super::ScriptAdapter, String> {
    use futures_util::FutureExt;
    use wrath_adapter_mqtt::{MqttTransport, MqttTransportEvent, QoS, RumqttcTransport};
    let mqtt = mqtt
        .filter(|m| m.enabled)
        .ok_or("Enable MQTT before adding a meter topic.")?;
    let topic = device["topic"]
        .as_str()
        .ok_or("Enter a meter topic.")?
        .to_owned();
    let wrath_core::EgressRule::LocalOnly { cidrs } = crate::runtime::mqtt_egress(mqtt) else {
        return Err("Choose a local MQTT broker.".into());
    };
    let addr = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        crate::runtime::resolve_local_addr("mqtt", &mqtt.host, mqtt.port, &cidrs),
    )
    .await
    .map_err(|_| "MQTT address lookup timed out.")?
    .map_err(|e| e.to_string())?;
    let mut config = crate::runtime::mqtt_client_config(mqtt, vault)
        .await
        .map_err(|e| e.to_string())?;
    config.host = addr.ip().to_string();
    config.client_id = format!(
        "{}-meter-{}",
        mqtt.client_id,
        slug(device["name"].as_str().unwrap_or_default()).ok_or("Enter a meter name.")?
    );
    let client = Arc::new(RumqttcTransport::connect(config));
    Ok(adapter.with_tcp_input(move || {
        let client = client.clone();
        let topic = topic.clone();
        async move {
            loop {
                match client.next_event().await? {
                    MqttTransportEvent::Connected => {
                        client.subscribe(&topic, QoS::AtMostOnce).await.ok()?
                    }
                    MqttTransportEvent::Message(msg)
                        if msg.topic == topic && msg.payload.len() <= 8192 =>
                    {
                        return Some(msg.payload)
                    }
                    MqttTransportEvent::Disconnected { .. } => {
                        // Drain consecutive queued disconnects so reconnect recovery is not
                        // delayed by stale entries buffered while the reader backed off.
                        let mut reconnected = false;
                        while let Some(next) = client.next_event().now_or_never() {
                            match next? {
                                MqttTransportEvent::Connected => {
                                    client.subscribe(&topic, QoS::AtMostOnce).await.ok()?;
                                    reconnected = true;
                                }
                                MqttTransportEvent::Message(msg)
                                    if msg.topic == topic && msg.payload.len() <= 8192 =>
                                {
                                    return Some(msg.payload);
                                }
                                MqttTransportEvent::Disconnected { .. } => reconnected = false,
                                _ => {}
                            }
                        }
                        if !reconnected {
                            return None;
                        }
                    }
                    _ => {}
                }
            }
        }
    }))
}

struct Instances(Vec<super::ScriptAdapter>);

#[async_trait::async_trait]
impl Adapter for Instances {
    fn manifest(&self) -> &wrath_core::AdapterManifest {
        self.0[0].manifest()
    }

    async fn run(
        &self,
        ctx: wrath_core::AdapterContext,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), wrath_core::CoreError> {
        futures_util::future::try_join_all(
            self.0
                .iter()
                .map(|instance| instance.run(ctx.clone(), shutdown.clone())),
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{CriticalPins, DriverSettings};
    use serde_json::json;
    use wrath_core::{Path, SchemaName};
    use wrath_plugin_host::ScriptPackage;

    #[test]
    fn channels_require_local_destinations_and_a_new_key_when_rerouted() {
        let plugins = super::super::bundled::catalog(None);
        let d = &plugins["notify"].derived;
        let check =
            |v: Value, saved: &Map<String, Value>, keys: &std::collections::BTreeSet<String>| {
                super::super::check_form(d, v.as_object().unwrap(), saved, keys)
            };
        let mut input = json!({"channels":[{"name":"Door","kind":"webhook","url":"http://192.168.1.20/events"}]});
        let empty = Default::default();
        assert!(check(input.clone(), &Map::new(), &empty).is_err());
        input["channels"][0]["secret"] = json!("signing key");
        let saved = check(input.clone(), &Map::new(), &empty).unwrap();
        assert_eq!(saved.secrets["channels.door.secret"], "signing key");
        assert!(saved.values["channels"][0].get("secret").is_none());
        let sealed = saved.secrets.keys().cloned().collect();
        let mut edit = Value::Object(saved.values.clone());
        edit["channels"][0]["url"] = json!("http://192.168.1.20/other");
        assert!(check(edit, &saved.values, &sealed).is_err());
        for url in [
            "http://127.0.0.1/events",
            "https://192.168.1.10/#token",
            "http://8.8.8.8/",
            "http://user@192.168.1.10",
        ] {
            input["channels"][0]["url"] = json!(url);
            assert!(check(input.clone(), &Map::new(), &empty).is_err());
        }
    }

    #[test]
    fn grouped_credentials_and_limits_are_checked_before_saving() {
        let plugins = super::super::bundled::catalog(None);
        let check = |id: &str, device: Value| {
            super::super::check_form(
                &plugins[id].derived,
                json!({"devices":[device]}).as_object().unwrap(),
                &Map::new(),
                &Default::default(),
            )
        };
        let mut yard =
            json!({"name":"Yard","host":"192.168.1.10","password":"password","max_run_secs":120.0});
        let checked = check("irrigation", yard.clone()).unwrap();
        assert_eq!(
            checked.secrets["devices.yard.password"],
            "5f4dcc3b5aa765d61d8327deb882cf99"
        );
        assert!(checked.values["devices"][0].get("password").is_none());
        for max in [0., 1.5, 7201.] {
            yard["max_run_secs"] = json!(max);
            assert!(check("irrigation", yard.clone()).is_err());
        }
        let mut meter =
            json!({"name":"Roof","host":"192.168.1.10","dialect":"envoy","token":"sample"});
        assert!(check("solar", meter.clone()).is_ok());
        meter["scheme"] = json!("http");
        assert!(check("solar", meter).is_err());
        assert!(check(
            "solar",
            json!({"name":"P1","dialect":"dsmr","transport":"mqtt","topic":"home/#"})
        )
        .is_err());
        let mut unit =
            json!({"name":"Hall","host":"192.168.1.11","kind":"midea","midea_version":"2"});
        assert!(check("hvac", unit.clone()).is_err());
        unit["key"] = json!("0123456789abcdef0123456789abcdef:0123456789abcdef0123456789abcdef");
        assert!(check("hvac", unit).is_ok());
        assert!(check(
            "tuya",
            json!({"name":"Plug","host":"192.168.1.9","device_id":"id","local_key":"short"})
        )
        .is_err());
    }

    #[tokio::test]
    async fn two_targets_share_the_inbox_but_keep_distinct_channels() {
        let source = include_str!("../../../../integrations/shelly/index.js");
        let source = format!(
            r#"{source}
            let on = false;
            ctx.http.fetch = async request => {{
                if (request.path === "/rpc/Switch.Set") on = request.query.on === "true";
                return {{ok:true, json:() => ({{sys:{{mac:"test"}}, "switch:0":{{output:on}}}})}};
            }};
        "#
        );
        let script = ScriptPackage::compile(&source, None).unwrap();
        let settings: DriverSettings = serde_json::from_value(json!({"devices":[
            {"name":"Porch light","host":"192.168.1.20","family":"switch"},
            {"name":"Desk","host":"192.168.1.21","family":"switch"}
        ]}))
        .unwrap();
        let values = super::super::PluginSettings {
            enabled: true,
            values: settings.fields.clone(),
            secrets: vec![],
            ..Default::default()
        };
        let instance = adapter(&script, &values, None, None).await.unwrap();
        let hub = wrath_adapter_sdk::TestHarness::new();
        crate::plugins::schemas::register(hub.bus()).unwrap();
        let pins = CriticalPins::new(hub.bus().clone());
        let wrapped = crate::typed_names::publishing(instance, None, pins.hook(Some(settings)));
        hub.mount_adapter(wrapped).await.unwrap();
        let schema = SchemaName::parse("switch@1").unwrap();
        for name in ["porch-light", "desk"] {
            let path = format!("/shelly/{name}-switch0");
            let fact = hub
                .next_fact_matching(&path, schema.clone(), std::time::Duration::from_secs(3))
                .await
                .unwrap();
            let alias = Path::new(format!("/shelly/{name}/switch/0")).unwrap();
            assert_eq!(hub.bus().paths().resolve(&alias), Some(fact.thing_id));
            let response = hub
                .request(&path, schema.clone(), json!({"on":true}))
                .await
                .unwrap();
            assert_eq!(response.payload, json!({"on":true}));
        }
        hub.shutdown();
    }
}
