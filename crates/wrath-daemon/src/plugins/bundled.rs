//! Curated plugins are offered from the binary. Only Add writes a plugin to disk.
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use wrath_plugin_host::manifest::Derived;
use wrath_plugin_host::package::{plain_dir, CODEC_FILE, MANIFEST_FILE};
use wrath_plugin_host::{PluginManifest, PsychoScriptCodec};

use super::PLUGINS_DIR;

struct Bundle {
    id: &'static str,
    manifest: &'static str,
    codec: &'static str,
}

macro_rules! bundle {
    ($id:literal) => {
        Bundle {
            id: $id,
            manifest: include_str!(concat!(
                "../../../../examples/plugins/",
                $id,
                "/plugin.toml"
            )),
            codec: include_str!(concat!("../../../../examples/plugins/", $id, "/codec.js")),
        }
    };
}

// Shelly and WiZ have built-in forms with the same ids.
const BUNDLES: &[Bundle] = &[
    bundle!("came-connect"),
    bundle!("ecobee"),
    bundle!("govee-cloud"),
    bundle!("kasa"),
    bundle!("nuki"),
    bundle!("ring"),
    bundle!("somfy-tahoma"),
    bundle!("yeelight"),
];

impl Bundle {
    fn derive(&self) -> Result<Derived, String> {
        let derived = PluginManifest::parse(self.manifest)
            .and_then(|manifest| manifest.derive())
            .map_err(|err| err.to_string())?;
        if derived.id != self.id || crate::integrations::static_id(self.id).is_some() {
            return Err("the plugin id does not match its folder or is already in use".into());
        }
        PsychoScriptCodec::compile(self.codec, &derived).map_err(|err| err.to_string())?;
        Ok(derived)
    }
}

// Validate the embedded sources once per hub. The normal loader checks the actual files
// again after installation, including any edits made by the owner.
pub(super) fn catalog() -> BTreeMap<&'static str, Derived> {
    BUNDLES
        .iter()
        .filter_map(|bundle| match bundle.derive() {
            Ok(derived) => Some((bundle.id, derived)),
            Err(reason) => {
                tracing::warn!(plugin = bundle.id, %reason, "Could not offer the bundled plugin");
                None
            }
        })
        .collect()
}

/// Publishes both files together. Existing folders, files and symbolic links stay untouched.
pub fn install_bundled_plugin(data_dir: &Path, id: &str) -> io::Result<PathBuf> {
    let bundle = BUNDLES
        .iter()
        .find(|bundle| bundle.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Unknown bundled plugin"))?;
    let root = data_dir.join(PLUGINS_DIR);
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    match builder.create(&root) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            plain_dir(&root).map_err(io::Error::other)?;
        }
        Err(err) => return Err(err),
    }
    let target = root.join(bundle.id);
    match fs::symlink_metadata(&target) {
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    // Scans skip dot folders. A rename cannot replace another writer's populated folder.
    let staging = root.join(format!(".install-{}", uuid::Uuid::now_v7()));
    builder.create(&staging)?;
    let result = (|| {
        crate::managed::write_private(&staging.join(MANIFEST_FILE), bundle.manifest.as_bytes())?;
        crate::managed::write_private(&staging.join(CODEC_FILE), bundle.codec.as_bytes())?;
        fs::rename(&staging, &target)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result?;
    if let Ok(dir) = fs::File::open(root) {
        let _ = dir.sync_all();
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installing_a_bundle_never_replaces_local_edits_or_accepts_an_arbitrary_path() {
        let data = tempfile::tempdir().unwrap();
        for id in ["shelly", "wiz", "../ring", "other"] {
            assert!(install_bundled_plugin(data.path(), id).is_err());
        }
        let dir = install_bundled_plugin(data.path(), "ring").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for (path, mode) in [
                (dir.clone(), 0o700),
                (dir.join(MANIFEST_FILE), 0o600),
                (dir.join(CODEC_FILE), 0o600),
            ] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    mode
                );
            }
        }
        fs::write(dir.join(CODEC_FILE), "local changes").unwrap();
        assert!(install_bundled_plugin(data.path(), "ring").is_err());
        assert_eq!(
            fs::read_to_string(dir.join(CODEC_FILE)).unwrap(),
            "local changes"
        );
        assert_eq!(fs::read_dir(dir.parent().unwrap()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn installing_a_bundle_refuses_a_linked_root() {
        let data = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), data.path().join(PLUGINS_DIR)).unwrap();
        assert!(install_bundled_plugin(data.path(), "ring").is_err());
        assert!(!outside.path().join("ring").exists());
    }
}
