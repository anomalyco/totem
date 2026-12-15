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

// Shelly and WiZ have built-in forms with the same ids.
const BUNDLES: &[Bundle] = &[
    bundle!("august-yale"),
    bundle!("came-connect"),
    bundle!("ecobee"),
    bundle!("govee-cloud"),
    bundle!("kasa"),
    bundle!("nuki"),
    bundle!("rachio"),
    bundle!("ring"),
    bundle!("schlage"),
    bundle!("somfy-tahoma"),
    bundle!("tesla"),
    bundle!("yeelight"),
];

impl Bundle {
    fn load(&self, ranges: Option<&[&str]>) -> Result<Installed, String> {
        let script = ScriptPackage::compile(self.source, ranges).map_err(|err| err.to_string())?;
        let derived = script.derived();
        if derived.id != self.id || crate::integrations::static_id(self.id).is_some() {
            return Err("the plugin id does not match its folder or is already in use".into());
        }
        Ok(Installed {
            derived: derived.clone(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    #[test]
    fn every_first_party_plugin_is_bundled_or_has_a_builtin_form() {
        const BUILT_IN_ADAPTER_IDS: &[&str] = &["shelly", "wiz"];
        for id in BUILT_IN_ADAPTER_IDS {
            assert!(
                crate::catalog::spec(id).is_some_and(|spec| spec.addable()),
                "{id}"
            );
        }

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations");
        let mut folders = Vec::new();
        for entry in fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                folders.push(entry.file_name().into_string().unwrap());
            }
        }
        folders.sort();

        let mut offered: Vec<_> = catalog(None).into_keys().collect();
        assert_eq!(offered.len(), BUNDLES.len(), "invalid or duplicate bundle");
        offered.extend_from_slice(BUILT_IN_ADAPTER_IDS);
        offered.sort_unstable();
        assert_eq!(
            folders, offered,
            "add missing first-party plugins to BUNDLES"
        );
    }
}
