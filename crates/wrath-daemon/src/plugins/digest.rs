//! Each LAN device gets one script context and its own host-bound credential.
use super::{form_field, problem, Derived, FormField, FormProblem, Map, Value};
use crate::catalog::slug;
use std::sync::Arc;
use wrath_adapter_vault::egress::HttpAuth;
use wrath_core::Adapter;

pub(super) fn grouped(d: &Derived) -> bool {
    (matches!(d.id.as_str(), "tuya" | "hvac" | "solar" | "irrigation")
        && d.discovery.targets.as_deref() == Some("devices")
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
        "shelly" | "irrigation" => "password",
        "tuya" => "local_key",
        "solar" => "token",
        _ => "key",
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
                .find(|f| f.key == "devices")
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
                items.push(credential);
                for item in items {
                    let (field, value) = match (d.id.as_str(), item.key.as_str()) {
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
    Some(format!("devices.{slug}.{field}"))
}

pub(super) fn keys<'a>(
    d: &Derived,
    values: &'a Map<String, Value>,
) -> impl Iterator<Item = String> + 'a {
    let field = field(d);
    values
        .get("devices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(move |item| key(item, field))
}

pub(super) fn host(values: &Map<String, Value>, target: &str) -> Option<String> {
    let field = target.rsplit('.').next()?;
    values
        .get("devices")?
        .as_array()?
        .iter()
        .find(|item| key(item, field).as_deref() == Some(target))?
        .get("host")?
        .as_str()
        .map(str::to_owned)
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
    let Some(devices) = values.get_mut("devices").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    let Some(spec) = derived.fields.iter().find(|spec| spec.key == field) else {
        return problem("devices", "Check the credential field.");
    };
    let mut names = std::collections::BTreeSet::new();
    for (i, device) in devices.iter_mut().enumerate() {
        let Some(id) = key(device, field) else {
            return problem(&format!("devices.{i}.name"), "Enter a device name.");
        };
        if !names.insert(id.clone()) {
            return problem(
                &format!("devices.{i}.name"),
                "Choose a different device name.",
            );
        }
        if let Some(credential) = device.as_object_mut().and_then(|d| d.remove(field)) {
            let path = format!("devices.{i}.{field}");
            if let Some(Value::String(credential)) =
                super::check_value(derived, spec, &path, &credential)?
            {
                let credential = match derived.id.as_str() {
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

pub(super) fn check_devices(
    derived: &Derived,
    checked: &super::Checked,
    sealed: &std::collections::BTreeSet<String>,
) -> Result<(), FormProblem> {
    if matches!(
        derived.id.as_str(),
        "hvac" | "tuya" | "vacuum" | "irrigation" | "solar"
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
                    "irrigation" | "vacuum" => 80,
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
    for device in settings.values["devices"]
        .as_array()
        .ok_or("Enter a device.")?
    {
        let field = field(script.derived());
        let key = key(device, field).ok_or("Enter a device name.")?;
        let scoped = Arc::new(super::VaultStore::in_memory());
        if settings.secrets.contains(&key) {
            let mut entry = vault
                .ok_or("Turn on the vault.")?
                .get(&principal, &key)
                .map_err(|e| e.to_string())?
                .ok_or("Save the device credential again.")?;
            let host = device["host"].as_str().ok_or("Enter the device address.")?;
            if entry.metadata.kind != wrath_adapter_vault::SecretKind::StaticToken
                || !entry.metadata.allows_host(host)
            {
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
        let adapter = super::ScriptAdapter::new(
            super::bundled::instance(script, device, settings.secrets.contains(&key))?,
            broker,
            Arc::new(wrath_plugin_host::MemoryKv::new()),
            serde_json::json!({"devices": [device]}),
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
                    MqttTransportEvent::Disconnected { .. } => return None,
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
