//! Each LAN device gets one script context and its own host-bound credential.
use super::{form_field, problem, Derived, FormField, FormProblem, Map, Value};
use crate::catalog::slug;
use std::sync::Arc;
use wrath_adapter_vault::egress::HttpAuth;
use wrath_core::Adapter;

pub(super) fn grouped(d: &Derived) -> bool {
    (d.id == "shelly"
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

fn field(d: &Derived) -> &'static str {
    if d.http.body_auth.is_some() {
        "key"
    } else {
        "password"
    }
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
    let spec = derived
        .fields
        .iter()
        .find(|spec| spec.key == field)
        .expect("grouped secret field");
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
                checked.secrets.insert(id, credential);
            }
        }
    }
    Ok(())
}

// Each script sees a single target. Its broker can look up only that
// device's credential, under the one name declared by the script.
pub(super) fn adapter(
    script: &super::ScriptPackage,
    settings: &super::PluginSettings,
    vault: Option<&Arc<super::VaultStore>>,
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
            if !entry.metadata.allows_host(host) {
                return Err("Save the credential again for the new address.".into());
            }
            entry.metadata.secret_name = field.into();
            entry.metadata.allowed_hosts = vec![host.into()];
            scoped.put(entry).map_err(|e| e.to_string())?;
        }
        let broker = Arc::new(super::EgressBroker::new(scoped));
        instances.push(super::ScriptAdapter::new(
            script.clone(),
            broker,
            Arc::new(wrath_plugin_host::MemoryKv::new()),
            serde_json::json!({"devices": [device]}),
        ));
    }
    if instances.is_empty() {
        return Err("Enter a device.".into());
    }
    Ok(Arc::new(Instances(instances)))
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
        let instance = adapter(&script, &values, None).unwrap();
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
