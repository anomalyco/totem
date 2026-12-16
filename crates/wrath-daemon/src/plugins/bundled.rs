//! First-party integrations run from the sources shipped in this binary.
use std::collections::BTreeMap;
use std::sync::Arc;

use wrath_plugin_host::ScriptPackage;

use super::{Installed, Program};

struct Bundle {
    id: &'static str,
    source: &'static str,
}

macro_rules! bundle {
    ($id:literal) => {
        Bundle {
            id: $id,
            source: include_str!(concat!("../../../../integrations/", $id, "/index.js")),
        }
    };
}

const BUNDLES: &[Bundle] = &[
    bundle!("august-yale"),
    bundle!("came-connect"),
    bundle!("ecobee"),
    bundle!("govee"),
    bundle!("govee-cloud"),
    bundle!("hvac"),
    bundle!("irrigation"),
    bundle!("kasa"),
    bundle!("lifx"),
    bundle!("meross"),
    bundle!("nuki"),
    bundle!("rachio"),
    bundle!("ring"),
    bundle!("schlage"),
    bundle!("shelly"),
    bundle!("solar"),
    bundle!("somfy-tahoma"),
    bundle!("sonoff"),
    bundle!("tesla"),
    bundle!("tuya"),
    bundle!("ups"),
    bundle!("vacuum"),
    bundle!("wiz"),
    bundle!("wled"),
    bundle!("yeelight"),
];

impl Bundle {
    fn load(&self, ranges: Option<&[&str]>) -> Result<Installed, String> {
        let fixed_replies = self.id == "govee" && ranges.is_none();
        let local;
        let ranges = if fixed_replies {
            local = [
                wrath_plugin_host::manifest::DEFAULT_LAN_CIDRS,
                &["127.0.0.1/32"],
            ]
            .concat();
            Some(local.as_slice())
        } else {
            ranges
        };
        let script = ScriptPackage::compile(self.source, ranges).map_err(|err| err.to_string())?;
        let derived = script.derived();
        if derived.id != self.id || crate::integrations::static_id(self.id).is_some() {
            return Err("the plugin id does not match its folder or is already in use".into());
        }
        let mut derived = derived.clone();
        // Loopback is reserved for the local reply socket, never a form target.
        if fixed_replies {
            derived.lan_cidrs.retain(|cidr| cidr != "127.0.0.1/32");
        }
        Ok(Installed {
            derived,
            program: Program::Script(Box::new(script)),
        })
    }
}

pub(super) fn catalog(ranges: Option<&[&str]>) -> BTreeMap<&'static str, Arc<Installed>> {
    BUNDLES
        .iter()
        .filter_map(|bundle| match bundle.load(ranges) {
            Ok(plugin) => Some((bundle.id, Arc::new(plugin))),
            Err(reason) => {
                tracing::warn!(plugin = bundle.id, %reason, "Could not offer the bundled plugin");
                None
            }
        })
        .collect()
}

/// Select the transport before the host inspects the script's authority.
/// A TCP session has no UDP or broadcast permission.
pub(super) fn kasa_tcp(ranges: Option<&[&str]>) -> Result<ScriptPackage, String> {
    let source = bundle!("kasa").source;
    let source = source.replacen("const useTcp = false;", "const useTcp = true;", 1);
    let package = ScriptPackage::compile(&source, ranges).map_err(|err| err.to_string())?;
    if package.derived().id != "kasa" || package.derived().tcp.is_none() {
        return Err("Could not load the Kasa TCP transport.".into());
    }
    Ok(package)
}

/// Compile each device's network capability before it starts. Only constants
/// from bundled programs and checked integer ports can enter the source.
pub(super) fn instance(
    script: &ScriptPackage,
    device: &serde_json::Value,
    authenticated: bool,
) -> Result<ScriptPackage, String> {
    let d = script.derived();
    let id = d.id.as_str();
    let (mut source, default) = match id {
        "hvac" if device["kind"] == "venstar" => (
            bundle!("hvac")
                .source
                .replacen("const useTcp = true;", "const useTcp = false;", 1),
            80,
        ),
        "hvac" => (bundle!("hvac").source.to_owned(), 6444),
        "tuya" => (bundle!("tuya").source.to_owned(), 6668),
        "vacuum" => (bundle!("vacuum").source.to_owned(), 80),
        "irrigation" => (bundle!("irrigation").source.to_owned(), 80),
        "solar" => {
            let (transport, port) = match device["dialect"].as_str() {
                Some("sunspec") => ("sunspec", 502),
                Some("dsmr") => ("dsmr", 1502),
                Some("envoy") if device["scheme"] == "http" => ("http", 80),
                _ => ("https", 443),
            };
            (
                bundle!("solar").source.replacen(
                    "const transport = \"https\";",
                    &format!("const transport = \"{transport}\";"),
                    1,
                ),
                port,
            )
        }
        _ => return Ok(script.clone()),
    };
    if !authenticated && matches!(id, "irrigation" | "solar") {
        source = source.replacen(
            "const authenticated = true;",
            "const authenticated = false;",
            1,
        );
    }
    if let Some(port) = device["port"].as_u64() {
        source = source.replacen(&format!("port: {default}"), &format!("port: {port}"), 1);
    }
    let ranges = d.lan_cidrs.iter().map(String::as_str).collect::<Vec<_>>();
    let instance = ScriptPackage::compile(&source, Some(&ranges)).map_err(|e| e.to_string())?;
    let expected = device["port"].as_u64().unwrap_or(default);
    if !matches!(instance.derived().transport, wrath_plugin_host::manifest::Transport::LanHttp { port } if u64::from(port)==expected)
    {
        return Err("Could not select the configured device port.".into());
    }
    Ok(instance)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    #[test]
    fn device_transports_keep_only_the_requested_port_and_credentials() {
        use serde_json::json;
        use wrath_plugin_host::manifest::Transport;
        let all = catalog(None);
        for (id, device, port, tcp) in [
            ("irrigation", json!({"port":8080}), 8080, false),
            ("vacuum", json!({"port":8888}), 8888, false),
            ("solar", json!({"dialect":"envoy"}), 443, false),
            (
                "solar",
                json!({"dialect":"envoy","scheme":"http","port":8888}),
                8888,
                false,
            ),
            ("solar", json!({"dialect":"sunspec"}), 502, true),
            ("solar", json!({"dialect":"dsmr","port":1520}), 1520, true),
            ("hvac", json!({"kind":"venstar"}), 80, false),
        ] {
            let Program::Script(base) = &all[id].program else {
                panic!()
            };
            let script = instance(base, &device, false).unwrap();
            let plan = script.derived();
            assert!(plan.secret_fields.is_empty(), "{id}");
            if tcp {
                assert_eq!(plan.tcp.as_ref().unwrap().port, port);
            } else {
                assert!(plan.tcp.is_none());
                assert!(matches!(plan.transport,Transport::LanHttp{port: p} if p==port));
            }
        }
    }

    #[test]
    fn every_first_party_plugin_is_bundled() {
        let tcp = kasa_tcp(None).unwrap();
        assert!(!tcp.derived().discovery.broadcast);
        assert_eq!(tcp.derived().tcp.as_ref().unwrap().port, 9999);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations");
        let mut folders = Vec::new();
        for entry in fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                folders.push(entry.file_name().into_string().unwrap());
            }
        }
        folders.sort();

        let offered: Vec<_> = catalog(None).into_keys().collect();
        assert_eq!(offered.len(), BUNDLES.len(), "invalid or duplicate bundle");
        assert_eq!(
            folders, offered,
            "add missing first-party plugins to BUNDLES"
        );
    }
}
